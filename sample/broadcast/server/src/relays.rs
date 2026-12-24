//! セッションと [`Broadcast`] を繋ぐ。ワイヤの形は `README.md` の「取り決め」。

use crate::broadcasts::{Broadcast, Group, Payload, Publisher};
use apus::{RecvStream, SendStream, Session};
use std::error::Error;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

type Failure = Box<dyn Error + Send + Sync>;

/// フレーム 1 枚の上限。4K のキーフレームでも数 MB に届かない。
const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

/// フレームの見出し: 長さ u32 と時刻 u64 (µs)。どちらもビッグエンディアン。
const FRAME_HEADER_LEN: usize = 12;

/// 視聴者向けの単方向ストリームの 1 バイト目。
const KIND_STATUS: u8 = 0;
const KIND_GROUP: u8 = 1;

/// 配信者が鍵を送ってくるまでの期限。
const KEY_DEADLINE: Duration = Duration::from_secs(5);

/// 次の区切りが始まってから、前の区切りを送り終えるまで待つ時間。過ぎたら捨てて
/// 最新へ飛ぶ。遅い視聴者の遅れが積み上がらない。
const GROUP_GRACE: Duration = Duration::from_millis(500);

const CLOSE_BAD_KEY: u32 = 1;
const CLOSE_REPLACED: u32 = 2;
const RESET_STALE: u32 = 1;

// ---- 配信者 -------------------------------------------------------------

pub async fn serve_publisher(session: Session, broadcast: Arc<Broadcast>, key: Arc<str>) {
    if !matches!(timeout(KEY_DEADLINE, verify_key(&session, &key)).await, Ok(Ok(true))) {
        println!("publisher    refused (bad key) {}", session.to_peer_address());
        let _ = session.close(CLOSE_BAD_KEY, "bad key").await;
        return;
    }
    let session = Arc::new(session);
    let (publisher, evicted) = broadcast.seat();
    let publisher = Arc::new(publisher);
    println!("publisher    live {}", session.to_peer_address());
    tokio::select! {
        () = accept_groups(&session, &broadcast, &publisher) => {}
        () = forward_audio(&session, &broadcast) => {}
        _ = session.wait_closed() => {}
        _ = evicted => { let _ = session.close(CLOSE_REPLACED, "replaced").await; }
    }
    broadcast.leave(&publisher);
    println!("publisher    gone {}", session.to_peer_address());
}

/// 双方向ストリーム 1 本で鍵を受け、合っていれば 1 バイト返す。
async fn verify_key(session: &Session, key: &str) -> Result<bool, Failure> {
    let (mut send, mut recv) = session.accept_bi().await?;
    let offered = recv.read_to_end(256).await?;
    // 比較の早さから鍵を探られないよう、ハッシュどうしを比べる。
    let digest = |bytes| ring::digest::digest(&ring::digest::SHA256, bytes);
    if digest(&offered).as_ref() != digest(key.as_bytes()).as_ref() {
        return Ok(false);
    }
    send.write_all(&[1]).await?;
    send.finish()?;
    Ok(true)
}

/// 区切りごとにタスクを分ける。次の区切りは、前の区切りの尻より先に着きうる。
async fn accept_groups(session: &Session, broadcast: &Arc<Broadcast>, publisher: &Arc<Publisher>) {
    let mut groups = JoinSet::new();
    while let Ok(mut stream) = session.accept_uni().await {
        while groups.try_join_next().is_some() {}
        let (broadcast, publisher) = (Arc::clone(broadcast), Arc::clone(publisher));
        groups.spawn(async move {
            // 途中で切れても、届いたフレームまでは配ってある。
            let _ = receive_group(&mut stream, &broadcast, &publisher).await;
            let _ = stream.stop(RESET_STALE);
        });
    }
}

async fn receive_group(
    stream: &mut RecvStream,
    broadcast: &Broadcast,
    publisher: &Publisher,
) -> Result<(), Failure> {
    let mut sequence = [0; 8];
    stream.read_exact(&mut sequence).await?;
    let Some(writer) = broadcast.open_group(publisher, u64::from_be_bytes(sequence)) else {
        return Ok(());
    };
    while writer.push(read_frame(stream).await?) {}
    Ok(())
}

/// 見出しごと返す。中継は中身を見ず、そのまま転送する。
async fn read_frame(stream: &mut RecvStream) -> Result<Payload, Failure> {
    let mut header = [0; FRAME_HEADER_LEN];
    stream.read_exact(&mut header).await?;
    let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if length > MAX_FRAME_LEN {
        return Err("frame is too large".into());
    }
    // 申告された長さを先に確保しない。届いたぶんだけ伸びる。
    let mut frame = header.to_vec();
    stream.take(length as u64).read_to_end(&mut frame).await?;
    if frame.len() != FRAME_HEADER_LEN + length {
        return Err("frame is truncated".into());
    }
    Ok(frame.into())
}

async fn forward_audio(session: &Session, broadcast: &Broadcast) {
    while let Ok(packet) = session.read_datagram().await {
        // 視聴者がいなければ失敗するだけ。
        let _ = broadcast.audio.send(packet.into());
    }
}

// ---- 視聴者 -------------------------------------------------------------

pub async fn serve_viewer(session: Session, broadcast: Arc<Broadcast>) {
    let result = tokio::select! {
        result = send_status(&session, &broadcast) => result,
        result = send_groups(&session, &broadcast) => result,
        () = send_audio(&session, &broadcast) => Ok(()),
        _ = session.wait_closed() => Ok(()),
    };
    if let Err(error) = result {
        println!("viewer       dropped {} {error}", session.to_peer_address());
    }
}

/// 配信中かどうかを 1 バイトずつ流し続ける。1 本に載せるので順序が入れ替わらない。
async fn send_status(session: &Session, broadcast: &Broadcast) -> Result<(), Failure> {
    let mut live = broadcast.live.subscribe();
    let mut stream = session.open_uni().await?;
    stream.write_all(&[KIND_STATUS]).await?;
    loop {
        let now = *live.borrow_and_update();
        stream.write_all(&[u8::from(now)]).await?;
        live.changed().await?;
    }
}

/// 常に最新の区切りだけを追う。途中の区切りは飛ばしてよい — どれも単独で復号できる。
async fn send_groups(session: &Session, broadcast: &Broadcast) -> Result<(), Failure> {
    let mut newest = broadcast.newest.subscribe();
    let mut next = 0;
    loop {
        let is_new = |group: &Option<Arc<Group>>| group.as_ref().is_some_and(|group| group.sequence >= next);
        let Some(group) = newest.wait_for(is_new).await?.clone() else { continue };
        next = group.sequence + 1;
        let mut stream = session.open_uni().await?;
        let superseded = async {
            let _ = newest.wait_for(|newer| newer.as_ref().is_some_and(|newer| newer.sequence >= next)).await;
            sleep(GROUP_GRACE).await;
        };
        let finished = tokio::select! {
            result = copy_group(&group, &mut stream) => { result?; true }
            () = superseded => false,
        };
        if finished {
            stream.finish()?;
        } else {
            stream.reset(RESET_STALE)?;
        }
    }
}

async fn copy_group(group: &Group, stream: &mut SendStream) -> Result<(), Failure> {
    let mut header = vec![KIND_GROUP];
    header.extend(group.sequence.to_be_bytes());
    stream.write_all(&header).await?;
    let mut state = group.state.subscribe();
    let mut sent = 0;
    loop {
        // 錠を握ったまま書かない。複製するのは参照だけ。
        let (frames, finished) = {
            let state = state.borrow_and_update();
            (state.frames[sent..].to_vec(), state.finished)
        };
        for frame in &frames {
            stream.write_all(frame).await?;
        }
        sent += frames.len();
        if finished {
            return Ok(());
        }
        state.changed().await?;
    }
}

async fn send_audio(session: &Session, broadcast: &Broadcast) {
    let mut audio = broadcast.audio.subscribe();
    loop {
        match audio.recv().await {
            // 到達保証がないので、送れなかったものは捨てる。
            Ok(packet) => drop(session.send_datagram(&packet)),
            Err(RecvError::Lagged(_)) => {}
            Err(RecvError::Closed) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apus::{SessionConfig, WebTransportClient, WebTransportServer};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use std::net::SocketAddr;

    /// 配信者と視聴者の経路だけを持つ中継を立て、繋ぐための設定を返す。
    fn open_relay(broadcast: &Arc<Broadcast>) -> (SocketAddr, rustls::ClientConfig) {
        let issued = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).expect("issues");
        let key = PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der());
        let certificate = issued.cert.der().clone();
        let bind = SocketAddr::from(([127, 0, 0, 1], 0));
        let server = WebTransportServer::bind(bind, vec![certificate.clone()], key.into()).expect("binds");
        let address = server.read_local_address().expect("is bound");
        let broadcast = Arc::clone(broadcast);
        tokio::spawn(async move {
            while let Some(Ok(connection)) = server.accept().await {
                let broadcast = Arc::clone(&broadcast);
                tokio::spawn(async move {
                    // `main` と同じく、相手が去るまで接続を手放さない。
                    while let Ok(incoming) = connection.accept_session().await {
                        let publishes = incoming.peek_request().path == "/publish";
                        let session = incoming.accept().await.expect("accepts");
                        if publishes {
                            serve_publisher(session, Arc::clone(&broadcast), "secret".into()).await;
                        } else {
                            serve_viewer(session, Arc::clone(&broadcast)).await;
                        }
                    }
                });
            }
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).expect("is a certificate");
        let tls = apus::infrastructure::transports::build_tls_config(roots).expect("builds");
        (address, tls)
    }

    async fn open_session(relay: &(SocketAddr, rustls::ClientConfig), path: &str) -> Session {
        let client = WebTransportClient::with_tls(relay.1.clone()).expect("opens");
        let authority = relay.0.to_string();
        client.connect(relay.0, &SessionConfig::new(&authority, path)).await.expect("connects")
    }

    async fn offer_key(session: &Session, key: &[u8]) -> bool {
        let (mut send, mut recv) = session.open_bi().await.expect("opens");
        send.write_all(key).await.expect("writes");
        send.finish().expect("finishes");
        recv.read_exact(&mut [0]).await.is_ok()
    }

    fn build_record(length: usize) -> Vec<u8> {
        let mut record = u32::try_from(length).expect("is small").to_be_bytes().to_vec();
        record.extend(7_u64.to_be_bytes());
        record.resize(FRAME_HEADER_LEN + length, 0xAB);
        record
    }

    /// 番号まで読んで返す。状態のストリームは読み飛ばす。
    async fn accept_group(viewer: &Session) -> (u64, RecvStream) {
        loop {
            let mut stream = viewer.accept_uni().await.expect("arrives");
            let mut kind = [0];
            stream.read_exact(&mut kind).await.expect("has a kind");
            if kind[0] == KIND_GROUP {
                let mut sequence = [0; 8];
                stream.read_exact(&mut sequence).await.expect("has a number");
                return (u64::from_be_bytes(sequence), stream);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn refuses_a_publisher_with_the_wrong_key() {
        let broadcast = Arc::new(Broadcast::new());
        let relay = open_relay(&broadcast);
        let session = open_session(&relay, "/publish").await;
        assert!(!offer_key(&session, b"guess").await);
        assert_eq!(session.wait_closed().await.expect("is told").code, CLOSE_BAD_KEY);
        assert!(!*broadcast.live.borrow());
    }

    /// 読まない視聴者がいても他の視聴者は止まらず、読まない側も最新へ飛ばされる。
    #[tokio::test(flavor = "multi_thread")]
    async fn relays_verbatim_and_skips_a_stalled_viewer_ahead() {
        let broadcast = Arc::new(Broadcast::new());
        let relay = open_relay(&broadcast);
        let publisher = open_session(&relay, "/publish").await;
        assert!(offer_key(&publisher, b"secret").await);
        let healthy = open_session(&relay, "/watch").await;
        let stalled = open_session(&relay, "/watch").await;

        // 1 本あたりの受信窓 (1.25 MB) を超える区切り。読まなければ途中で止まる。
        let large = build_record(3 * 1024 * 1024);
        let small = build_record(100);
        for (sequence, record) in [(0_u64, &large), (1, &small)] {
            let mut stream = publisher.open_uni().await.expect("opens");
            stream.write_all(&sequence.to_be_bytes()).await.expect("writes");
            stream.write_all(record).await.expect("writes");
            stream.finish().expect("finishes");

            let (number, mut group) = accept_group(&healthy).await;
            assert_eq!(number, sequence);
            assert!(group.read_to_end(8 * 1024 * 1024).await.expect("is whole") == *record);
        }

        let (number, mut stale) = accept_group(&stalled).await;
        assert_eq!(number, 0);
        let (number, mut fresh) = accept_group(&stalled).await;
        assert_eq!(number, 1);
        assert_eq!(fresh.read_to_end(1024).await.expect("is whole"), small);
        assert!(stale.read_to_end(8 * 1024 * 1024).await.is_err());
    }
}
