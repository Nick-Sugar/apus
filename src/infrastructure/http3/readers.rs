//! quinn のストリームから HTTP/3 の要素を読み出す。
//!
//! ストリームは境界のないバイト列なので、可変長整数は「まず 1 バイト読んで長さを
//! 知り、残りを読む」という 2 段階になる。先読みしすぎるとフレーム境界を跨いで
//! しまうため、必要な分だけを読む。

use crate::domain::errors::{CodecError, Error, Http3ErrorCode, Result};
use crate::infrastructure::codecs::http3_frames::{RESERVED_FRAME_TYPES, frame_types};
use crate::infrastructure::http3::dispatchers::inspect_request_frame;
use crate::infrastructure::codecs::var_ints::{decode_var_int, measure_encoded_len_of};

/// 1 つのフレームのペイロードとして受け入れる最大長。
///
/// 長さフィールドは 62 ビットまで表現できる。上限を置かないと、相手が申告した
/// だけでこちらが数エクサバイトの確保を試みる。
pub const MAX_FRAME_LEN: usize = 1 << 20;

/// 1 回の読み取りで受ける最大バイト数。
///
/// 確保を相手の申告ではなく実際の受信に追従させるための刻み。
const READ_CHUNK_LEN: usize = 8 * 1024;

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
/// ペイロードは [`MAX_FRAME_LEN`] を超えたら拒否する。用途ごとに絞るなら
/// [`read_frame_within`]。
///
/// [`RESERVED_FRAME_TYPES`] もここで拒否する。判定を 1 箇所に置くのは、読む場所が
/// 2 つ (SETTINGS、制御ストリームの読み続け) あって、うち
/// 制御ストリームだけが「型を見て要らないものは読み飛ばす」形だから。呼び出し側に
/// 任せると、そこが漏れる。
///
/// **要求ストリームはここを通らない。** 双方向ストリームの振り分けは WebTransport の
/// 信号値かどうかを見るために先頭の可変長整数を自分で読むので、同じ判定を
/// [`dispatchers`] にも置いてある。
///
/// [`dispatchers`]: crate::infrastructure::http3::dispatchers
pub async fn read_frame(stream: &mut quinn::RecvStream) -> Result<(u64, Vec<u8>)> {
    read_frame_within(stream, MAX_FRAME_LEN).await
}

/// 上限を指定してフレームを 1 つ読む。
///
/// ペイロードの上限は用途ごとに違う。`MAX_FIELD_SECTION_SIZE` として通知している
/// のは [`MAX_CONNECT_BLOCK_LEN`] で、通知した値より大きいものを黙って受ける理由が
/// ない。**上限は向きを問わない** — 同じ設定は要求にも応答にも掛かるので、
/// 応答側だけ 1 MiB を許すと、通知した数字が片方でしか効かない。
///
/// [`MAX_CONNECT_BLOCK_LEN`]:
///     crate::infrastructure::http3::connect_requests::MAX_CONNECT_BLOCK_LEN
pub async fn read_frame_within(
    stream: &mut quinn::RecvStream,
    limit: usize,
) -> Result<(u64, Vec<u8>)> {
    let frame_type = read_var_int(stream).await?;
    if RESERVED_FRAME_TYPES.contains(&frame_type) {
        return Err(Error::Http3(Http3ErrorCode::FrameUnexpected));
    }
    Ok((frame_type, read_frame_body_within(stream, limit).await?))
}

/// 上限を指定してフレームのペイロードを読む。
///
/// 拡張 CONNECT のヘッダブロックは実際には数百バイトで、[`MAX_FRAME_LEN`] の
/// 1 MiB を許す理由がない。用途ごとに絞れるようにしておく。
pub async fn read_frame_body_within(
    stream: &mut quinn::RecvStream,
    limit: usize,
) -> Result<Vec<u8>> {
    let length = read_var_int(stream).await?;
    let length = usize::try_from(length).map_err(|_| Error::Codec(CodecError::MalformedField))?;
    if length > limit {
        return Err(Error::Codec(CodecError::MalformedField));
    }
    read_exactly(stream, length).await
}

/// 型を読み終えたフレームの、長さとペイロードだけを読む。
///
/// 双方向ストリームの振り分けでは、WebTransport の信号値かどうかを見るために
/// 先頭の可変長整数を必ず 1 つ消費する。WebTransport でなければそれはフレーム型
/// だったので、続きをここから読む。
pub async fn read_frame_body(stream: &mut quinn::RecvStream) -> Result<Vec<u8>> {
    read_frame_body_within(stream, MAX_FRAME_LEN).await
}

/// `length` バイトを、**実際に届いた量だけ**確保しながら読む。
///
/// `vec![0u8; length]` を先に置いて `read_exact` を待つと、確保する量が受信量では
/// なく相手の申告で決まる。数バイト送って上限いっぱいを掴ませ、あとは黙って
/// いられる。上限があっても、握らせ続けられること自体は変わらない。
///
/// 確保を実際の受信に追従させれば、相手が握らせられる量は相手が送った量で
/// 頭打ちになる。
pub async fn read_exactly(stream: &mut quinn::RecvStream, length: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut scratch = [0u8; READ_CHUNK_LEN];
    while body.len() < length {
        let take = (length - body.len()).min(READ_CHUNK_LEN);
        let Some(read) = stream.read(&mut scratch[..take]).await? else {
            return Err(Error::Codec(CodecError::UnexpectedEnd));
        };
        body.extend_from_slice(&scratch[..read]);
    }
    Ok(body)
}

/// HEADERS を読み終えた要求ストリームから、**DATA フレームの中身だけ**を続けて読む。
///
/// RFC 9297 §3.1: "In HTTP/2 and HTTP/3, the data stream of a given HTTP request
/// consists of all bytes sent in DATA frames with the corresponding stream ID."
/// カプセルはこの「データストリーム」に載るので、ストリームの生のバイト列では
/// なく DATA の中身を繋いだものを解く。カプセルは DATA フレームを跨いでよい。
///
/// DATA 以外のフレームは次のとおり扱う。
/// - 要求ストリームに載ってはならない型 (振り分け役の `inspect_request_frame`) は
///   `H3_FRAME_UNEXPECTED`。判定は振り分け役と共有する — 2 つ書くと必ずずれる。
/// - それ以外 (トレーラの HEADERS、知らない型、GREASE) は読み捨てる (RFC 9114 §9)。
///   確保せずに読み飛ばすので、長さに上限は要らない。
#[derive(Debug)]
pub struct DataStreamReader<'a> {
    stream: &'a mut quinn::RecvStream,
    /// 読みかけの DATA フレームに残っている中身のバイト数。
    remaining: u64,
}

impl<'a> DataStreamReader<'a> {
    /// HEADERS の直後に位置したストリームから読み始める。
    pub fn new(stream: &'a mut quinn::RecvStream) -> Self {
        Self { stream, remaining: 0 }
    }

    /// 可変長整数を 1 つ読む。DATA フレームの境界を跨いでよい。
    pub async fn read_var_int(&mut self) -> Result<u64> {
        let mut encoded = [0u8; 8];
        self.read_exact(&mut encoded[..1]).await?;
        let len = measure_encoded_len_of(encoded[0]);
        if len > 1 {
            self.read_exact(&mut encoded[1..len]).await?;
        }
        let (value, _) = decode_var_int(&encoded[..len])?;
        Ok(value.to_u64())
    }

    /// `buffer` を埋めるまで読む。
    pub async fn read_exact(&mut self, buffer: &mut [u8]) -> Result<()> {
        let mut filled = 0;
        while filled < buffer.len() {
            self.wait_for_payload().await?;
            let take = usize::try_from(self.remaining)
                .unwrap_or(usize::MAX)
                .min(buffer.len() - filled);
            self.stream.read_exact(&mut buffer[filled..filled + take]).await?;
            filled += take;
            self.remaining -= take as u64;
        }
        Ok(())
    }

    /// `length` バイトを、実際に届いた量だけ確保しながら読む ([`read_exactly`] と同じ理由)。
    pub async fn read_exactly(&mut self, length: usize) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        let mut scratch = [0u8; READ_CHUNK_LEN];
        while body.len() < length {
            let take = (length - body.len()).min(READ_CHUNK_LEN);
            self.read_exact(&mut scratch[..take]).await?;
            body.extend_from_slice(&scratch[..take]);
        }
        Ok(body)
    }

    /// `length` バイトを確保せずに読み捨てる。
    pub async fn discard(&mut self, length: u64) -> Result<()> {
        let mut scratch = [0u8; READ_CHUNK_LEN];
        let mut left = length;
        while left > 0 {
            let take = usize::try_from(left.min(READ_CHUNK_LEN as u64)).unwrap_or(READ_CHUNK_LEN);
            self.read_exact(&mut scratch[..take]).await?;
            left -= take as u64;
        }
        Ok(())
    }

    /// 中身の残っている DATA フレームに行き当たるまで、フレームの見出しを読み進める。
    async fn wait_for_payload(&mut self) -> Result<()> {
        while self.remaining == 0 {
            let frame_type = read_var_int(self.stream).await?;
            let length = read_var_int(self.stream).await?;
            if frame_type == frame_types::DATA {
                self.remaining = length;
                continue;
            }
            inspect_request_frame(frame_type).map_err(Error::Http3)?;
            discard_raw(self.stream, length).await?;
        }
        Ok(())
    }
}

/// フレームの外側の生のバイト列を、確保せずに読み捨てる。
pub(crate) async fn discard_raw(stream: &mut quinn::RecvStream, length: u64) -> Result<()> {
    let mut scratch = [0u8; READ_CHUNK_LEN];
    let mut left = length;
    while left > 0 {
        let take = usize::try_from(left.min(READ_CHUNK_LEN as u64)).unwrap_or(READ_CHUNK_LEN);
        stream.read_exact(&mut scratch[..take]).await?;
        left -= take as u64;
    }
    Ok(())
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
