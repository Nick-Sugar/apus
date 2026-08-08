//! ユースケース: WebTransport のデータグラムを送出可能な形に組み立てる。
//!
//! WebTransport のデータグラムは HTTP Datagram (RFC 9297 §2.1) として運ばれ、
//! それがさらに QUIC の DATAGRAM フレーム (RFC 9221 §4) に載る。
//!
//! ```text
//! QUIC DATAGRAM フレーム
//!   └─ HTTP Datagram ペイロード
//!        ├─ Quarter Stream ID (i)   ← セッションの識別子
//!        └─ アプリケーションデータ
//! ```
//!
//! draft-ietf-webtrans-http3-16 §4.5 では、WebTransport はコンテキスト ID を使わず、
//! クォータストリーム ID の直後からアプリケーションデータが始まる。

use crate::domain::entities::sessions::Session;
use crate::domain::errors::{Error, Result};
use crate::domain::values::session_ids::SessionId;
use crate::domain::values::var_ints::VarInt;
use crate::infrastructure::codecs::buffers::Writer;

/// セッション ID を書くのに必要なバイト数を求める。
pub fn measure_prefix_len(session_id: SessionId) -> Result<usize> {
    let quarter = VarInt::try_from_u64(session_id.to_quarter_id())?;
    Ok(quarter.measure_encoded_len())
}

/// アプリケーションデータを HTTP Datagram ペイロードとして書き、その長さを返す。
///
/// 返ったバイト列をそのまま QUIC の DATAGRAM フレームのペイロードにする。
pub fn write_datagram_payload(
    session_id: SessionId,
    application_data: &[u8],
    destination: &mut [u8],
) -> Result<usize> {
    let mut writer = Writer::new(destination);
    writer.write_var_int_from(session_id.to_quarter_id())?;
    writer.write_bytes(application_data)?;
    Ok(writer.to_position())
}

/// セッションの状態を確かめてからデータグラムを組み立てる。
///
/// セッションが確立していない、または相手が DATAGRAM 拡張に対応していない場合は
/// [`Error::Closed`] を返す。
pub fn send_datagram(
    session: &Session,
    application_data: &[u8],
    destination: &mut [u8],
) -> Result<usize> {
    if !session.accepts_datagrams() {
        return Err(Error::Closed);
    }
    write_datagram_payload(session.to_id(), application_data, destination)
}

/// 1 つの QUIC データグラムに載せられるアプリケーションデータの最大長を求める。
///
/// `max_datagram_frame_size` は相手が通知した DATAGRAM フレームの上限
/// (RFC 9221 §3)。フレーム型とフレーム長フィールドの分を差し引く。
pub fn measure_capacity(
    session_id: SessionId,
    max_datagram_frame_size: u64,
    packet_overhead: usize,
) -> Result<usize> {
    let limit = usize::try_from(max_datagram_frame_size).unwrap_or(usize::MAX);
    let prefix = measure_prefix_len(session_id)?;
    // フレーム型 (1) + 長さフィールド (最大 4) を控えめに見積もる。
    let framing = 1 + 4 + prefix + packet_overhead;
    Ok(limit.saturating_sub(framing))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::codecs::buffers::Reader;

    fn establish_session(quarter: u64, accepts_datagrams: bool) -> Session {
        let session_id = SessionId::try_from_quarter_id(quarter).expect("client bidi");
        let mut session = Session::begin(session_id);
        session.record_connect_response(200, accepts_datagrams).expect("2xx");
        session
    }

    #[test]
    fn prefixes_the_payload_with_the_quarter_stream_id() {
        let session = establish_session(1, true);
        let mut buffer = [0u8; 32];
        let written = send_datagram(&session, b"hello", &mut buffer).expect("room");

        let mut reader = Reader::new(&buffer[..written]);
        assert_eq!(reader.read_var_int().expect("valid").to_u64(), 1);
        assert_eq!(reader.peek_remaining(), b"hello");
    }

    #[test]
    fn carries_an_empty_payload() {
        let session = establish_session(2, true);
        let mut buffer = [0u8; 8];
        let written = send_datagram(&session, b"", &mut buffer).expect("room");
        assert_eq!(written, 1);
    }

    #[test]
    fn refuses_to_send_before_the_session_is_established() {
        let session_id = SessionId::try_from_quarter_id(1).expect("client bidi");
        let session = Session::begin(session_id);
        let mut buffer = [0u8; 32];
        assert!(matches!(send_datagram(&session, b"hello", &mut buffer), Err(Error::Closed)));
    }

    #[test]
    fn refuses_to_send_when_the_peer_declined_datagrams() {
        let session = establish_session(1, false);
        let mut buffer = [0u8; 32];
        assert!(matches!(send_datagram(&session, b"hello", &mut buffer), Err(Error::Closed)));
    }

    #[test]
    fn grows_the_prefix_with_the_session_id() {
        // クォータ ID 63 は 1 バイト、64 は 2 バイトの可変長整数になる。
        let small = SessionId::try_from_quarter_id(63).expect("client bidi");
        let large = SessionId::try_from_quarter_id(64).expect("client bidi");
        assert_eq!(measure_prefix_len(small).expect("in range"), 1);
        assert_eq!(measure_prefix_len(large).expect("in range"), 2);
    }

    #[test]
    fn subtracts_the_framing_cost_from_the_advertised_limit() {
        let session_id = SessionId::try_from_quarter_id(1).expect("client bidi");
        let capacity = measure_capacity(session_id, 1200, 30).expect("in range");
        assert_eq!(capacity, 1200 - (1 + 4 + 1 + 30));
    }

    #[test]
    fn reports_zero_capacity_when_the_limit_is_tiny() {
        let session_id = SessionId::try_from_quarter_id(1).expect("client bidi");
        assert_eq!(measure_capacity(session_id, 4, 0).expect("in range"), 0);
    }
}
