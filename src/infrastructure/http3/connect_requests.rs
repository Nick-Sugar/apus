//! 拡張 CONNECT (RFC 9220) の送受信。
//!
//! WebTransport のセッションは、クライアントが開いた双方向ストリーム上の
//! `:method = CONNECT` / `:protocol = webtransport` から始まる
//! (draft-ietf-webtrans-http3 §3.3)。そのストリーム ID がそのままセッション ID になり、
//! ストリームはセッションが終わるまで開いたままになる。

use crate::application::use_cases::open_sessions::SessionRequest;
use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::http3_frames::frame_types;
use crate::infrastructure::codecs::qpack::find_status;
use crate::infrastructure::http3::readers::read_frame;

/// 拡張 CONNECT リクエストを組み立てる作業バッファの大きさ。
const REQUEST_BUFFER_LEN: usize = 1024;

/// 拡張 CONNECT を送り、応答の `:status` を返す。
///
/// 応答が 2xx ならセッションが確立する。判定そのものはドメイン側
/// ([`crate::domain::entities::sessions::Session::record_connect_response`]) が行う。
pub async fn send_connect_request(
    send: &mut quinn::SendStream,
    receive: &mut quinn::RecvStream,
    request: &SessionRequest<'_>,
) -> Result<u16> {
    let mut buffer = [0u8; REQUEST_BUFFER_LEN];
    let mut writer = Writer::new(&mut buffer);
    crate::application::use_cases::open_sessions::write_connect_frame(request, &mut writer)?;
    let written = writer.to_position();
    send.write_all(&buffer[..written]).await?;

    read_response_status(receive).await
}

/// 応答の HEADERS フレームを読み、`:status` を取り出す。
///
/// CONNECT の応答より前に他のフレームが来ることは許されない
/// (RFC 9114 §4.1)。来たら `H3_FRAME_UNEXPECTED`。
async fn read_response_status(receive: &mut quinn::RecvStream) -> Result<u16> {
    let (frame_type, payload) = read_frame(receive).await?;
    if frame_type != frame_types::HEADERS {
        return Err(Error::Http3(Http3ErrorCode::FrameUnexpected));
    }
    Ok(find_status(&payload)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::use_cases::open_sessions::write_connect_frame;
    use crate::infrastructure::codecs::buffers::Reader;
    use crate::infrastructure::codecs::http3_frames::{Http3Frame, decode_http3_frame};
    use crate::infrastructure::codecs::qpack::FieldIterator;

    #[test]
    fn builds_a_headers_frame_carrying_the_extended_connect() {
        let request = SessionRequest {
            authority: "example.com:4433",
            path: "/echo",
            origin: Some("https://example.com"),
        };
        let mut buffer = [0u8; REQUEST_BUFFER_LEN];
        let mut writer = Writer::new(&mut buffer);
        write_connect_frame(&request, &mut writer).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        let Http3Frame::Headers { block } = decode_http3_frame(&mut reader).expect("valid frame")
        else {
            panic!("expected a HEADERS frame");
        };
        let fields: Vec<(String, String)> = FieldIterator::new(block)
            .expect("valid prefix")
            .map(|line| {
                let line = line.expect("valid line");
                (
                    String::from_utf8(line.name.to_vec()).expect("utf8"),
                    String::from_utf8(line.value.to_vec()).expect("utf8"),
                )
            })
            .collect();
        assert!(fields.contains(&(":method".into(), "CONNECT".into())));
        assert!(fields.contains(&(":protocol".into(), "webtransport".into())));
        assert!(fields.contains(&(":authority".into(), "example.com:4433".into())));
    }
}
