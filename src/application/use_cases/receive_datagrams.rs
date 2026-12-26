//! ユースケース: 受信した QUIC DATAGRAM フレームを WebTransport のデータグラムとして解く。
//!
//! 対になる送信側の説明は [`send_datagrams`] を参照。
//!
//! [`send_datagrams`]: super::send_datagrams

use crate::domain::errors::Result;
use crate::domain::values::session_ids::SessionId;
use crate::infrastructure::codecs::buffers::Reader;

/// 受信したデータグラム。ペイロードは入力バッファを借用する。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReceivedDatagram<'a> {
    /// 宛先セッション。
    pub session_id: SessionId,
    /// アプリケーションデータ。
    pub application_data: &'a [u8],
}

/// HTTP Datagram ペイロードを分解する。
pub fn read_datagram_payload(payload: &[u8]) -> Result<ReceivedDatagram<'_>> {
    let mut reader = Reader::new(payload);
    let quarter = reader.read_var_int()?.to_u64();
    let session_id = SessionId::try_from_quarter_id(quarter)?;
    Ok(ReceivedDatagram { session_id, application_data: reader.peek_remaining() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::use_cases::send_datagrams::write_datagram_payload;

    #[test]
    fn round_trips_through_the_send_path() {
        let session_id = SessionId::try_from_quarter_id(5).expect("client bidi");
        let mut buffer = [0u8; 64];
        let written =
            write_datagram_payload(session_id, b"round trip", &mut buffer).expect("room");

        let datagram = read_datagram_payload(&buffer[..written]).expect("valid payload");
        assert_eq!(datagram.session_id, session_id);
        assert_eq!(datagram.application_data, b"round trip");
    }

    #[test]
    fn reports_a_payload_with_no_quarter_stream_id() {
        use crate::domain::errors::{CodecError, Error};
        assert!(matches!(
            read_datagram_payload(&[]),
            Err(Error::Codec(CodecError::UnexpectedEnd))
        ));
    }
}
