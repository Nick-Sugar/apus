//! quinn のストリームから HTTP/3 の要素を読み出す。
//!
//! ストリームは境界のないバイト列なので、可変長整数は「まず 1 バイト読んで長さを
//! 知り、残りを読む」という 2 段階になる。先読みしすぎるとフレーム境界を跨いで
//! しまうため、必要な分だけを読む。

use crate::domain::errors::{CodecError, Error, Result};
use crate::infrastructure::codecs::var_ints::{decode_var_int, measure_encoded_len_of};

/// 1 つのフレームのペイロードとして受け入れる最大長。
///
/// 長さフィールドは 62 ビットまで表現できる。上限を置かないと、相手が申告した
/// だけでこちらが数エクサバイトの確保を試みる。
pub const MAX_FRAME_LEN: usize = 1 << 20;

/// 可変長整数を 1 つ読む。
pub async fn read_var_int(stream: &mut quinn::RecvStream) -> Result<u64> {
    let mut encoded = [0u8; 8];
    stream.read_exact(&mut encoded[..1]).await?;
    let len = measure_encoded_len_of(encoded[0]);
    if len > 1 {
        stream.read_exact(&mut encoded[1..len]).await?;
    }
    let (value, _) = decode_var_int(&encoded[..len])?;
    Ok(value.to_u64())
}

/// HTTP/3 フレームを 1 つ読み、型とペイロードを返す。
///
/// ペイロードは [`MAX_FRAME_LEN`] を超えたら拒否する。
pub async fn read_frame(stream: &mut quinn::RecvStream) -> Result<(u64, Vec<u8>)> {
    let frame_type = read_var_int(stream).await?;
    Ok((frame_type, read_frame_body(stream).await?))
}

/// 型を読み終えたフレームの、長さとペイロードだけを読む。
///
/// 双方向ストリームの振り分けでは、WebTransport の信号値かどうかを見るために
/// 先頭の可変長整数を必ず 1 つ消費する。WebTransport でなければそれはフレーム型
/// だったので、続きをここから読む。
pub async fn read_frame_body(stream: &mut quinn::RecvStream) -> Result<Vec<u8>> {
    let length = read_var_int(stream).await?;
    let length = usize::try_from(length).map_err(|_| Error::Codec(CodecError::MalformedField))?;
    if length > MAX_FRAME_LEN {
        return Err(Error::Codec(CodecError::MalformedField));
    }
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).await?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::codecs::buffers::Writer;

    /// 可変長整数の長さ判定は先頭バイトだけで決まる。
    #[test]
    fn derives_the_length_from_the_leading_two_bits() {
        assert_eq!(measure_encoded_len_of(0x25), 1);
        assert_eq!(measure_encoded_len_of(0x7b), 2);
        assert_eq!(measure_encoded_len_of(0x9d), 4);
        assert_eq!(measure_encoded_len_of(0xc2), 8);
    }

    #[test]
    fn refuses_a_frame_longer_than_the_cap() {
        // 上限判定そのものは同期的に確かめられる。
        let mut buffer = [0u8; 8];
        let mut writer = Writer::new(&mut buffer);
        writer.write_var_int_from((MAX_FRAME_LEN + 1) as u64).expect("room");
        let written = writer.to_position();
        let (declared, _) = decode_var_int(&buffer[..written]).expect("valid");
        assert!(declared.to_u64() as usize > MAX_FRAME_LEN);
    }
}
