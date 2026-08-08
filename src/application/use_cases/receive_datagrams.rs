//! ユースケース: 受信した QUIC DATAGRAM フレームを WebTransport のデータグラムとして解く。
//!
//! 対になる送信側の説明は [`send_datagrams`] を参照。
//!
//! [`send_datagrams`]: super::send_datagrams

use crate::domain::entities::session_registries::SessionRegistry;
use crate::domain::errors::{Error, Http3ErrorCode, Result};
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

/// データグラムを分解し、宛先セッションが受け取れる状態か確かめる。
///
/// 未知のセッション宛のデータグラムは破棄する (draft-ietf-webtrans-http3-16 §4.5)。
/// 呼び出し側が破棄と異常を区別できるよう、破棄すべき場合は [`None`] を返す。
pub fn receive_datagram<'a>(
    sessions: &SessionRegistry,
    payload: &'a [u8],
) -> Result<Option<ReceivedDatagram<'a>>> {
    let datagram = read_datagram_payload(payload)?;
    let Some(session) = sessions.find(datagram.session_id) else {
        return Ok(None);
    };
    if !session.accepts_datagrams() {
        return Ok(None);
    }
    Ok(Some(datagram))
}

/// クォータストリーム ID が欠けているデータグラムを弾く。
///
/// 空のペイロードはプロトコル違反 (RFC 9297 §2.1)。
pub fn verify_not_empty(payload: &[u8]) -> Result<()> {
    if payload.is_empty() {
        return Err(Error::Http3(Http3ErrorCode::MessageError));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::entities::sessions::Session;
    use crate::application::use_cases::send_datagrams::write_datagram_payload;

    fn make_registry(quarter: u64, accepts_datagrams: bool) -> SessionRegistry {
        let session_id = SessionId::try_from_quarter_id(quarter).expect("client bidi");
        let mut session = Session::begin(session_id);
        session.record_connect_response(200, accepts_datagrams).expect("2xx");
        let mut registry = SessionRegistry::new();
        registry.insert(session).expect("new id");
        registry
    }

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
    fn delivers_a_datagram_addressed_to_a_live_session() {
        let registry = make_registry(1, true);
        let payload = [0x01u8, b'h', b'i'];
        let datagram = receive_datagram(&registry, &payload).expect("valid").expect("delivered");
        assert_eq!(datagram.application_data, b"hi");
    }

    #[test]
    fn drops_a_datagram_for_an_unknown_session() {
        let registry = make_registry(1, true);
        let payload = [0x09u8, b'h', b'i'];
        assert_eq!(receive_datagram(&registry, &payload).expect("valid"), None);
    }

    #[test]
    fn drops_a_datagram_for_a_session_that_declined_them() {
        let registry = make_registry(1, false);
        let payload = [0x01u8, b'h', b'i'];
        assert_eq!(receive_datagram(&registry, &payload).expect("valid"), None);
    }

    #[test]
    fn accepts_a_datagram_with_no_application_data() {
        let registry = make_registry(1, true);
        let payload = [0x01u8];
        let datagram = receive_datagram(&registry, &payload).expect("valid").expect("delivered");
        assert!(datagram.application_data.is_empty());
    }

    #[test]
    fn reports_a_payload_with_no_quarter_stream_id() {
        use crate::domain::errors::CodecError;
        assert!(matches!(
            verify_not_empty(&[]),
            Err(Error::Http3(Http3ErrorCode::MessageError))
        ));
        assert!(matches!(
            read_datagram_payload(&[]),
            Err(Error::Codec(CodecError::UnexpectedEnd))
        ));
    }
}
