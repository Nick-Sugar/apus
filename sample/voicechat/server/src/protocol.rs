//! ブラウザとのやり取りの形。
//!
//! - **制御ストリーム。** ブラウザが最初に開く双方向ストリーム 1 本。4 バイト
//!   (ビッグエンディアン) の長さ + JSON を並べる。発言、サーバとチャンネルの作成、
//!   ボイスチャンネルの出入り。落ちてはならないのでストリームに載せる。
//! - **音声。** Opus の 1 フレーム (20 ms、100 バイト前後) をデータグラム 1 つに
//!   載せる。遅れて届いた音は要らないので再送のないデータグラムが合う。
//! - **映像。** VP8 の 1 フレームを単方向ストリーム 1 本に載せる。キーフレームは
//!   データグラムの上限 (約 1200 バイト) を超えるので、FIN を区切りに使う。
//!
//! 音声と映像の先頭には [`MEDIA_HEADER_LEN`] バイトの見出しを置く。
//!
//! | バイト | 中身 |
//! |------|------|
//! | 0 | 種類 ([`KIND_AUDIO`]・[`KIND_VIDEO`]) |
//! | 1 | 印 (映像: bit0 がキーフレーム。音声: チャンネル数) |
//! | 2..6 | 送り手の利用者 ID。**サーバが上書きする** |
//! | 6..14 | 時刻 (マイクロ秒) |

use crate::store::{Channel, ChannelKind, Guild, Message};
use apus::RecvStream;
use serde::{Deserialize, Serialize};

pub const MEDIA_HEADER_LEN: usize = 14;
pub const KIND_AUDIO: u8 = 1;
pub const KIND_VIDEO: u8 = 2;

/// 制御ストリームの 1 件の上限。発言の上限 ([`MAX_BODY_CHARS`]) を UTF-8 と JSON の
/// 退避で膨らませても収まる大きさ。
const MAX_REQUEST_LEN: usize = 32 * 1024;

pub const MAX_NAME_CHARS: usize = 32;
pub const MAX_BODY_CHARS: usize = 2000;

#[derive(Deserialize, Debug)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Request {
    Hello { name: String },
    CreateGuild { name: String },
    CreateChannel { guild: i64, name: String, kind: ChannelKind },
    History { channel: i64 },
    Say { channel: i64, body: String },
    JoinVoice { channel: i64 },
    LeaveVoice,
}

#[derive(Serialize, Clone, Debug)]
pub struct Participant {
    pub id: u32,
    pub name: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct VoiceState {
    pub channel: i64,
    pub members: Vec<Participant>,
}

#[derive(Serialize, Debug)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Event {
    Welcome { you: u32, name: String, guilds: Vec<Guild>, voice: Vec<VoiceState> },
    Guild { guild: Guild },
    Channel { channel: Channel },
    History { channel: i64, messages: Vec<Message> },
    Message { message: Message },
    Voice(VoiceState),
    Error { message: String },
}

pub enum ReadError {
    /// ストリームが終わった、または切れた。続けられない。
    Closed,
    /// 区切りは読めたが中身が読めない。次の 1 件は読める。
    Malformed,
}

/// 制御ストリームから 1 件読む。
pub async fn read_request(receive: &mut RecvStream) -> Result<Request, ReadError> {
    let mut length = [0u8; 4];
    receive.read_exact(&mut length).await.map_err(|_| ReadError::Closed)?;
    let length = u32::from_be_bytes(length) as usize;
    // 申告が大きすぎる相手とは区切りを合わせ直せないので、続けない。
    if length > MAX_REQUEST_LEN {
        return Err(ReadError::Closed);
    }
    let mut body = vec![0u8; length];
    receive.read_exact(&mut body).await.map_err(|_| ReadError::Closed)?;
    serde_json::from_slice(&body).map_err(|_| ReadError::Malformed)
}

/// 長さを前置した JSON にする。配る相手が何人でも 1 度だけ組み立てる。
pub fn encode_event(event: &Event) -> Vec<u8> {
    let json = serde_json::to_vec(event).expect("events always serialise");
    let mut frame = Vec::with_capacity(4 + json.len());
    frame.extend_from_slice(&(json.len() as u32).to_be_bytes());
    frame.extend_from_slice(&json);
    frame
}

/// 名前 (利用者・サーバ・チャンネル) を確かめ、前後の空白を落として返す。
pub fn verify_name(name: &str) -> Option<String> {
    let name = name.trim();
    let length = name.chars().count();
    let printable = !name.chars().any(char::is_control);
    ((1..=MAX_NAME_CHARS).contains(&length) && printable).then(|| name.to_owned())
}

/// 発言を確かめる。改行とタブだけは通す。
pub fn verify_body(body: &str) -> Option<String> {
    let length = body.trim().chars().count();
    let printable = !body.chars().any(|c| c.is_control() && c != '\n' && c != '\t');
    ((1..=MAX_BODY_CHARS).contains(&length) && printable).then(|| body.trim().to_owned())
}

/// 届いた音声か映像の見出しを確かめ、送り手を `sender` で上書きする。
///
/// **送り手はブラウザに名乗らせない。** 名乗らせると、他人の声や映像として
/// 流し込める。
pub fn stamp_sender(packet: &mut [u8], kind: u8, sender: u32) -> bool {
    if packet.len() <= MEDIA_HEADER_LEN || packet[0] != kind {
        return false;
    }
    packet[2..6].copy_from_slice(&sender.to_be_bytes());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overwrites_whatever_sender_the_browser_claimed() {
        let mut packet = vec![KIND_AUDIO, 1, 9, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 7, 0xaa];
        assert!(stamp_sender(&mut packet, KIND_AUDIO, 5));
        assert_eq!(packet[2..6], 5u32.to_be_bytes());
        assert_eq!(packet[13..], [7, 0xaa]);
    }

    #[test]
    fn refuses_a_packet_of_the_wrong_kind_or_with_no_payload() {
        let mut video = vec![KIND_VIDEO; MEDIA_HEADER_LEN + 1];
        assert!(!stamp_sender(&mut video, KIND_AUDIO, 1));
        let mut header_only = vec![KIND_AUDIO; MEDIA_HEADER_LEN];
        assert!(!stamp_sender(&mut header_only, KIND_AUDIO, 1));
    }

    #[test]
    fn trims_names_and_refuses_empty_long_or_control_ones() {
        assert_eq!(verify_name("  alice "), Some("alice".into()));
        assert_eq!(verify_name("   "), None);
        assert_eq!(verify_name(&"x".repeat(MAX_NAME_CHARS + 1)), None);
        assert_eq!(verify_name("a\u{7}b"), None);
        assert_eq!(verify_body("line\nline"), Some("line\nline".into()));
        assert_eq!(verify_body("a\u{0}"), None);
    }

    #[test]
    fn reads_requests_in_the_shape_the_page_sends() {
        let request: Request =
            serde_json::from_str(r#"{"t":"create_channel","guild":1,"name":"x","kind":"voice"}"#).unwrap();
        assert!(matches!(request, Request::CreateChannel { kind: ChannelKind::Voice, .. }));
        assert!(matches!(serde_json::from_str(r#"{"t":"leave_voice"}"#).unwrap(), Request::LeaveVoice));
        let frame = encode_event(&Event::Error { message: "x".into() });
        let length = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(&frame[4..], br#"{"t":"error","message":"x"}"#);
        assert_eq!(length, frame.len() - 4);
    }
}
