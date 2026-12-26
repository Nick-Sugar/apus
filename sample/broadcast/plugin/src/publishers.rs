//! 中継への接続と送信。ワイヤの形は `sample/broadcast/README.md` の「取り決め」。

use apus::{SendStream, Session, SessionConfig, WebTransportClient};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

pub type Failure = Box<dyn Error + Send + Sync>;

const PATH: &str = "/publish";

/// 送り待ちのフレーム数。60 fps で約 1 秒。溢れたら次のキーフレームまで捨てる。
const VIDEO_BACKLOG: usize = 60;

const CONNECT_DEADLINE: Duration = Duration::from_secs(10);

/// 送り残しを出し切るのを待つ時間。
const FLUSH_DEADLINE: Duration = Duration::from_millis(500);

/// OBS の `plugin_config/apus-broadcast/config.json`。
#[derive(Deserialize)]
pub struct Config {
    /// 中継が起動ごとに書く `publish.json` の場所。
    pub connection: PathBuf,
    #[serde(default = "default_video_encoder")]
    pub video_encoder: String,
    /// kbps。
    #[serde(default = "default_video_bitrate")]
    pub video_bitrate: u32,
    /// kbps。
    #[serde(default = "default_audio_bitrate")]
    pub audio_bitrate: u32,
}

fn default_video_encoder() -> String {
    "obs_x264".to_owned()
}

fn default_video_bitrate() -> u32 {
    6000
}

fn default_audio_bitrate() -> u32 {
    160
}

/// 中継の `publish.json`。
#[derive(Deserialize)]
struct Connection {
    address: String,
    certificate: Vec<u8>,
    key: String,
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, Failure> {
    let text = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(serde_json::from_slice(&text).map_err(|error| format!("{}: {error}", path.display()))?)
}

struct Frame {
    is_key: bool,
    record: Vec<u8>,
}

/// 符号化スレッドが使う口。どの操作も待たない。落とすと [`Pump::run`] が終わる。
pub struct Link {
    session: Arc<Session>,
    video: VideoQueue,
}

impl Link {
    /// 送れずに捨てたら `false`。
    pub fn push_video(&mut self, is_key: bool, timestamp: u64, parts: [&[u8]; 2]) -> bool {
        self.video.push(Frame { is_key, record: encode_frame(timestamp, parts) })
    }

    /// 到達保証がないので、送れなかったものは捨てる。
    pub fn push_audio(&self, timestamp: u64, packet: &[u8]) {
        let mut datagram = timestamp.to_be_bytes().to_vec();
        datagram.extend_from_slice(packet);
        let _ = self.session.send_datagram(&datagram);
    }
}

struct VideoQueue {
    frames: mpsc::Sender<Frame>,
    /// 捨てたフレームに続くものは復号できない。次のキーフレームを待つ。
    waits_for_key: bool,
}

impl VideoQueue {
    fn push(&mut self, frame: Frame) -> bool {
        if self.waits_for_key && !frame.is_key {
            return false;
        }
        self.waits_for_key = self.frames.try_send(frame).is_err();
        !self.waits_for_key
    }
}

fn encode_frame(timestamp: u64, parts: [&[u8]; 2]) -> Vec<u8> {
    let length = parts[0].len() + parts[1].len();
    let mut record = Vec::with_capacity(12 + length);
    // 中継の上限 (4 MiB) を超える長さは、切り詰めずに向こうで断らせる。
    record.extend(u32::try_from(length).unwrap_or(u32::MAX).to_be_bytes());
    record.extend(timestamp.to_be_bytes());
    record.extend(parts[0]);
    record.extend(parts[1]);
    record
}

/// 溜まったフレームを中継へ書く側。
pub struct Pump {
    client: WebTransportClient,
    session: Arc<Session>,
    frames: mpsc::Receiver<Frame>,
}

impl Pump {
    /// [`Link`] が落ちれば `Ok`、中継との接続が切れれば `Err`。
    pub async fn run(mut self) -> Result<(), Failure> {
        let result = tokio::select! {
            result = write_groups(&self.session, &mut self.frames) => result,
            closed = self.session.wait_closed() => Err(match closed {
                Ok(info) => format!("the relay closed the session: {info:?}").into(),
                Err(error) => error.into(),
            }),
        };
        if result.is_ok() {
            let _ = self.session.close(0, "").await;
            // 終了カプセルが飛ぶ前に接続を閉じない。
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = tokio::time::timeout(FLUSH_DEADLINE, self.client.shutdown()).await;
        result
    }
}

/// キーフレームごとに単方向ストリームを替える。詰まっても次の区切りからやり直せる。
async fn write_groups(session: &Session, frames: &mut mpsc::Receiver<Frame>) -> Result<(), Failure> {
    let mut group: Option<SendStream> = None;
    let mut sequence = 0_u64;
    while let Some(frame) = frames.recv().await {
        if frame.is_key {
            if let Some(mut finished) = group.take() {
                finished.finish()?;
            }
            let mut stream = session.open_uni().await?;
            stream.write_all(&sequence.to_be_bytes()).await?;
            sequence += 1;
            group = Some(stream);
        }
        if let Some(stream) = &mut group {
            stream.write_all(&frame.record).await?;
        }
    }
    if let Some(mut finished) = group {
        finished.finish()?;
    }
    Ok(())
}

/// `publish.json` を読んで繋ぎ、鍵を渡す。
pub async fn connect(path: &Path) -> Result<(Link, Pump), Failure> {
    let connection: Connection = read_json(path)?;
    tokio::time::timeout(CONNECT_DEADLINE, establish(&connection))
        .await
        .map_err(|_| "timed out connecting to the relay")?
}

async fn establish(connection: &Connection) -> Result<(Link, Pump), Failure> {
    // 中継は自己署名。その 1 枚だけを信頼の根にする。検証は省かない。
    let mut roots = rustls::RootCertStore::empty();
    roots.add(connection.certificate.clone().into())?;
    let client = WebTransportClient::with_tls(apus::infrastructure::transports::build_tls_config(roots)?)?;
    let config = SessionConfig::new(&connection.address, PATH);
    let session = Arc::new(client.connect(connection.address.parse()?, &config).await?);

    let (mut send, mut recv) = session.open_bi().await?;
    send.write_all(connection.key.as_bytes()).await?;
    send.finish()?;
    recv.read_exact(&mut [0]).await.map_err(|_| "the relay refused the key")?;

    let (frames, receiver) = mpsc::channel(VIDEO_BACKLOG);
    let link =
        Link { session: Arc::clone(&session), video: VideoQueue { frames, waits_for_key: true } };
    Ok((link, Pump { client, session, frames: receiver }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_frame(is_key: bool) -> Frame {
        Frame { is_key, record: Vec::new() }
    }

    #[test]
    fn drops_until_the_next_keyframe_after_overflowing() {
        let (frames, mut receiver) = mpsc::channel(2);
        let mut queue = VideoQueue { frames, waits_for_key: true };
        assert!(!queue.push(build_frame(false)));
        assert!(queue.push(build_frame(true)));
        assert!(queue.push(build_frame(false)));
        assert!(!queue.push(build_frame(false)));

        receiver.try_recv().expect("has two frames");
        // 空きができても、参照先を失ったフレームは出さない。
        assert!(!queue.push(build_frame(false)));
        assert!(queue.push(build_frame(true)));
        assert!(!queue.push(build_frame(true)));
    }

    #[test]
    fn writes_the_length_and_timestamp_before_both_parts() {
        let record = encode_frame(0x0102, [b"ab", b"c"]);
        assert_eq!(record, b"\0\0\0\x03\0\0\0\0\0\0\x01\x02abc");
    }

    #[test]
    fn fills_in_everything_but_the_connection() {
        let config: Config =
            serde_json::from_str(r#"{"connection":"C:\\a\\publish.json"}"#).expect("parses");
        assert_eq!(
            (config.video_encoder.as_str(), config.video_bitrate, config.audio_bitrate),
            ("obs_x264", 6000, 160)
        );
    }
}
