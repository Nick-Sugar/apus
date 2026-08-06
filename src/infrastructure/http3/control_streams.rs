//! HTTP/3 の制御ストリーム (RFC 9114 §6.2.1)。
//!
//! 各端点は接続の最初に単方向ストリームを 1 本開き、型 `0x00` を書いてから
//! SETTINGS を送る。このストリームは接続が終わるまで閉じてはならない。閉じると
//! 相手は `H3_CLOSED_CRITICAL_STREAM` で接続を落とす。
//!
//! そのため [`open_control_stream`] が返す送信ストリームは、セッションが生きている
//! 間ずっと保持し続ける必要がある。

use crate::application::use_cases::open_sessions::{
    PeerCapabilities, read_peer_capabilities, write_client_settings,
};
use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::http3_frames::{frame_types, stream_types};
use crate::infrastructure::http3::readers::{read_frame, read_var_int};

/// SETTINGS フレームを組み立てる作業バッファの大きさ。
const SETTINGS_BUFFER_LEN: usize = 128;

/// 制御ストリームを開き、SETTINGS を送る。
///
/// 戻り値の送信ストリームは接続が終わるまで保持すること。
pub async fn open_control_stream(
    connection: &quinn::Connection,
    max_sessions: u64,
) -> Result<quinn::SendStream> {
    let mut buffer = [0u8; SETTINGS_BUFFER_LEN];
    let mut writer = Writer::new(&mut buffer);
    writer.write_var_int_from(stream_types::CONTROL)?;
    write_client_settings(max_sessions, &mut writer)?;
    let written = writer.to_position();

    let mut stream = connection.open_uni().await?;
    stream.write_all(&buffer[..written]).await?;
    Ok(stream)
}

/// サーバの制御ストリームを待ち、最初の SETTINGS を読む。
///
/// 制御ストリームより先に他の単方向ストリーム (QPACK など) が来ることがあるため、
/// 型 `0x00` が現れるまで読み飛ばす。読み飛ばしたストリームは呼び出し側へ返して
/// 保持してもらう。捨てると `STOP_SENDING` が飛び、相手が接続を落とす。
pub async fn read_peer_settings(
    connection: &quinn::Connection,
) -> Result<(PeerCapabilities, Vec<quinn::RecvStream>)> {
    let mut retained = Vec::new();
    loop {
        let mut stream = connection.accept_uni().await?;
        let stream_type = read_var_int(&mut stream).await?;
        if stream_type != stream_types::CONTROL {
            retained.push(stream);
            continue;
        }
        let capabilities = read_settings_frame(&mut stream).await?;
        retained.push(stream);
        return Ok((capabilities, retained));
    }
}

/// 制御ストリームの最初のフレームを SETTINGS として読む。
///
/// RFC 9114 §6.2.1 は制御ストリームの最初のフレームが SETTINGS であることを
/// 要求する。違えば接続を落とすべき違反。
async fn read_settings_frame(stream: &mut quinn::RecvStream) -> Result<PeerCapabilities> {
    let (frame_type, payload) = read_frame(stream).await?;
    if frame_type != frame_types::SETTINGS {
        return Err(Error::Http3(Http3ErrorCode::MissingSettings));
    }
    read_peer_capabilities(&payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::codecs::buffers::Reader;
    use crate::infrastructure::codecs::http3_frames::{Http3Frame, decode_http3_frame};

    #[test]
    fn writes_the_stream_type_before_the_settings() {
        let mut buffer = [0u8; SETTINGS_BUFFER_LEN];
        let mut writer = Writer::new(&mut buffer);
        writer.write_var_int_from(stream_types::CONTROL).expect("room");
        write_client_settings(1, &mut writer).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        assert_eq!(reader.read_var_int().expect("valid").to_u64(), stream_types::CONTROL);
        assert!(matches!(
            decode_http3_frame(&mut reader).expect("valid frame"),
            Http3Frame::Settings { .. }
        ));
    }
}
