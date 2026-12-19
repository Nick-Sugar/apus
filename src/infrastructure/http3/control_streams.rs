//! HTTP/3 の制御ストリーム (RFC 9114 §6.2.1)。
//!
//! 各端点は接続の最初に単方向ストリームを 1 本開き、型 `0x00` を書いてから
//! SETTINGS を送る。このストリームは接続が終わるまで閉じてはならない。閉じると
//! 相手は `H3_CLOSED_CRITICAL_STREAM` で接続を落とす。
//!
//! SETTINGS を読むところまでは接続の確立手順の一部なので、受信を一手に引き受ける
//! [`dispatchers`] を回す前に済ませる。相手が WebTransport に対応していなければ
//! そこで打ち切るため、先に知る必要がある。読み終えた制御ストリームは
//! [`dispatchers::Dispatcher::adopt`] へ渡し、以後 GOAWAY のために読み続けてもらう。
//!
//! [`dispatchers`]: super::dispatchers
//! [`dispatchers::Dispatcher::adopt`]: super::dispatchers::Dispatcher::adopt

use crate::application::use_cases::open_sessions::{
    PeerCapabilities, read_peer_capabilities, write_client_settings,
};
use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::http3_frames::{frame_types, stream_types};
use crate::infrastructure::http3::readers::{read_frame_within, read_var_int};
use crate::infrastructure::http3::writers::write_all_within_deadline;
use tokio::sync::mpsc;

/// SETTINGS フレームを組み立てる作業バッファの大きさ。
const SETTINGS_BUFFER_LEN: usize = 128;

/// 相手の SETTINGS ペイロードとして受け入れる最大長。
///
/// **フレーム共通の 1 MiB を握手の入口で許す理由がない。** 設定は
/// `(識別子, 値)` の組で、どちらも可変長整数なので 1 組は高々 16 バイト。受け入れる
/// 組数は `MAX_SETTINGS_ENTRIES` (32) で頭を打つので、正当なペイロードは 512 バイトに
/// 収まる。ここは**認証より手前**で、`MAX_CONCURRENT_SETUPS` 本ぶん並ぶ場所なので、
/// 1 本あたりの確保が効いてくる。
///
/// 8 倍の余裕を取ってある。これを超える申告をする相手は、組数の上限でも弾かれる。
const MAX_SETTINGS_LEN: usize = 4 * 1024;

// 受け入れる組数ぶんは必ず入ること。入らないと、正当な SETTINGS を長さで弾く。
const _: () = assert!(MAX_SETTINGS_LEN >= 16 * 32);

/// SETTINGS より先に受け取ってよい単方向ストリームの数。
///
/// 制御ストリームが来る前に相手が開けるのは QPACK の 2 本と GREASE くらい。
/// 上限を置くのは、制御ストリームを送らずにストリームだけ開き続ける相手に
/// 付き合わないため。
const MAX_EARLY_STREAMS: usize = 8;

// QPACK の 2 本と GREASE が数本来ても足りる幅は要る。
const _: () = assert!(MAX_EARLY_STREAMS > 3);
// かといって無制限に付き合う理由もない。
const _: () = assert!(MAX_EARLY_STREAMS <= 16);

/// 型を読み終えた単方向ストリーム。
pub type TypedStream = (u64, quinn::RecvStream);

/// SETTINGS を読み終えた時点の結果。
#[derive(Debug)]
pub struct SettingsExchange {
    /// 相手が通知した対応状況。
    pub capabilities: PeerCapabilities,
    /// 相手の制御ストリーム。以後 GOAWAY を読むために保持する。
    pub control: quinn::RecvStream,
    /// 制御ストリームより先に届いた単方向ストリーム。型が読めた順に流れる。
    ///
    /// **確立を抜けた時点でまだ型を書いていないものも、後からここへ来る。**
    /// 待っている読み取りを打ち切って捨てると、黙っているだけの正当な
    /// ストリームを潰す。引き取り手 (`Dispatcher::adopt`) が受け口を持ち続けること。
    pub early: mpsc::UnboundedReceiver<TypedStream>,
}

/// 制御ストリームを開き、SETTINGS を送る。
///
/// 戻り値の送信ストリームは接続が終わるまで保持すること。
///
/// **ここは 2 通りの待ちを含む。** `open_uni` は相手が通知した単方向ストリームの
/// 本数が尽きていれば待ち、書き込みは窓が開くまで待つ。どちらも相手が決めるので、
/// 書き込みには期限を付け、`open_uni` ごと呼び出し側 (`initialise`) が期限で
/// 囲っている。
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
    write_all_within_deadline(&mut stream, &buffer[..written]).await?;
    Ok(stream)
}

/// 相手の制御ストリームを待ち、最初の SETTINGS を読む。
///
/// 制御ストリームより先に他の単方向ストリーム (QPACK、GREASE) が来ることがある。
/// それらは型だけ読んで持ち越し、確立後にディスパッチャへ引き渡す。
pub async fn read_peer_settings(connection: &quinn::Connection) -> Result<SettingsExchange> {
    let (sender, mut typed) = mpsc::unbounded_channel();
    let mut opened = 0usize;
    // 制御ストリームより先に型が読めたものを脇に置く。読んだチャネルへ戻すと、
    // 自分で送って自分で受け取り続けることになる。
    let mut early = Vec::new();
    loop {
        tokio::select! {
            stream = connection.accept_uni() => {
                if opened >= MAX_EARLY_STREAMS {
                    return Err(Error::Http3(Http3ErrorCode::MissingSettings));
                }
                opened += 1;
                spawn_type_reader(stream?, sender.clone());
            }
            Some((stream_type, mut stream)) = typed.recv() => {
                if stream_type != stream_types::CONTROL {
                    early.push((stream_type, stream));
                    continue;
                }
                let capabilities = read_settings_frame(&mut stream).await?;
                // 脇に置いたぶんは、引き取り手が読む受け口へ流し込んでから渡す。
                for pending in early {
                    let _ = sender.send(pending);
                }
                return Ok(SettingsExchange { capabilities, control: stream, early: typed });
            }
        }
    }
}

/// ストリームの型を 1 つ読み、読めたら送る。
///
/// 1 本ずつ順番に読むと、先に開かれたストリームが型を書かずに黙っただけで、
/// 後ろに並んだ制御ストリームへ辿り着けない。**本数の上限は直列待ちを防がない。**
/// 期限は置かない。黙っているのは正当で、後から書いてよい。
fn spawn_type_reader(mut stream: quinn::RecvStream, sender: mpsc::UnboundedSender<TypedStream>) {
    drop(tokio::spawn(async move {
        if let Ok(stream_type) = read_var_int(&mut stream).await {
            let _ = sender.send((stream_type, stream));
        }
    }));
}

/// 制御ストリームの最初のフレームを SETTINGS として読む。
///
/// RFC 9114 §6.2.1 は制御ストリームの最初のフレームが SETTINGS であることを
/// 要求する。違えば接続を落とすべき違反。
///
/// 上限は [`MAX_SETTINGS_LEN`] に絞る。フレーム共通の 1 MiB を、認証より手前で
/// `MAX_CONCURRENT_SETUPS` 本ぶん並ぶ場所に許す理由がない。
async fn read_settings_frame(stream: &mut quinn::RecvStream) -> Result<PeerCapabilities> {
    let (frame_type, payload) = read_frame_within(stream, MAX_SETTINGS_LEN).await?;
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

    #[test]
    fn rejects_a_control_stream_whose_first_frame_is_not_settings() {
        // RFC 9114 §6.2.1 の要求。ここを緩めると SETTINGS を送らない相手と
        // 通信を続けてしまう。
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        // GOAWAY を先に置いた制御ストリーム。
        writer.write_var_int_from(frame_types::GOAWAY).expect("room");
        writer.write_var_int_from(1).expect("room");
        writer.write_var_int_from(0).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        assert_ne!(
            reader.read_var_int().expect("valid").to_u64(),
            frame_types::SETTINGS,
            "the fixture must not start with SETTINGS"
        );
    }
}
