//! 繋いでいる利用者と、その間の中継。
//!
//! サーバは届いた音声と映像を**復号せずに**同じボイスチャンネルの他の人へ
//! 配るだけ (SFU の形)。混ぜたり符号化し直したりしない。

use crate::protocol::{
    self, Event, KIND_AUDIO, KIND_VIDEO, Participant, ReadError, Request, VoiceState,
};
use crate::store::{self, ChannelKind, Store, StoreError};
use apus::{SendStream, Session};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{MissedTickBehavior, interval, timeout};

/// 繋いでから名乗るまでの期限。名乗らない相手に席を握らせない。
const HELLO_DEADLINE: Duration = Duration::from_secs(10);

/// 制御ストリームの要求の間隔。毎秒 20 件まで。絞らないと 1 人の連投で
/// 全員の [`EVENT_BACKLOG`] を押し流せる。
const REQUEST_INTERVAL: Duration = Duration::from_millis(50);

/// 1 人に送り切れていない知らせの数。溢れたら、その人は読めていないので切る。
/// 黙って落とすと発言が欠けたまま気づけない。
const EVENT_BACKLOG: usize = 256;

/// 1 人に送り切れていない映像フレームの数。溢れたら落とす。遅れた映像は要らない。
const VIDEO_BACKLOG: usize = 8;

/// 映像 1 フレームの上限。相手が長さを決める確保なので上限が要る。
const MAX_VIDEO_FRAME: usize = 512 * 1024;

/// 1 つのボイスチャンネルに入れる人数。中継は人数の 2 乗で増える。
const MAX_VOICE_MEMBERS: usize = 8;

/// こちらから開くストリームを書き切る期限。枠を出さない相手に握らせない。
const WRITE_DEADLINE: Duration = Duration::from_secs(5);

/// 名乗らない・読まない相手を切るときの符号 (応用の符号、draft §5)。
const CLOSE_MISBEHAVED: u32 = 1;

/// 1 人ぶんの送り待ち。長さ前置の知らせか、映像フレーム 1 枚。
type Outbox = mpsc::Sender<Arc<[u8]>>;

pub struct Hub {
    store: Store,
    members: Mutex<HashMap<u32, Member>>,
    next_id: AtomicU32,
}

struct Member {
    name: String,
    session: Arc<Session>,
    events: Outbox,
    video: Outbox,
    voice: Option<i64>,
}

impl Hub {
    pub fn new(store: Store) -> Self {
        Self { store, members: Mutex::new(HashMap::new()), next_id: AtomicU32::new(1) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u32, Member>> {
        self.members.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 1 人ぶんの寿命。名乗りを待ち、要求を捌き、切れたら片付ける。
    pub async fn serve(self: Arc<Self>, session: Arc<Session>) {
        let Some((send, mut receive, name)) = wait_for_hello(&session).await else {
            let _ = session.close(CLOSE_MISBEHAVED, "say hello first").await;
            return;
        };
        let (events, events_inbox) = mpsc::channel(EVENT_BACKLOG);
        let (video, video_inbox) = mpsc::channel(VIDEO_BACKLOG);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.lock().insert(
            id,
            Member { name: name.clone(), session: Arc::clone(&session), events, video, voice: None },
        );
        println!("joined       {id} {name:?}");
        let tasks: [JoinHandle<()>; 4] = [
            tokio::spawn(write_events(send, events_inbox)),
            tokio::spawn(write_video(Arc::clone(&session), video_inbox)),
            tokio::spawn(Arc::clone(&self).relay_audio(id, Arc::clone(&session))),
            tokio::spawn(Arc::clone(&self).relay_video(id, Arc::clone(&session))),
        ];
        self.welcome(id, &name).await;

        let mut pace = interval(REQUEST_INTERVAL);
        pace.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let request = match protocol::read_request(&mut receive).await {
                Ok(request) => request,
                Err(ReadError::Malformed) => {
                    self.reply(id, Event::Error { message: "malformed request".into() });
                    continue;
                }
                Err(ReadError::Closed) => break,
            };
            pace.tick().await;
            if let Err(message) = self.handle(id, &name, request).await {
                self.reply(id, Event::Error { message });
            }
        }

        self.leave(id);
        for task in tasks {
            task.abort();
        }
        let _ = session.close(0, "bye").await;
        println!("left         {id} {name:?}");
    }

    async fn welcome(&self, id: u32, name: &str) {
        let guilds = match self.store.run(|connection| store::list_guilds(connection)).await {
            Ok(guilds) => guilds,
            Err(error) => return eprintln!("list guilds failed: {error}"),
        };
        let voice = self.collect_voice_states();
        self.reply(id, Event::Welcome { you: id, name: name.to_owned(), guilds, voice });
    }

    async fn handle(&self, id: u32, name: &str, request: Request) -> Result<(), String> {
        match request {
            Request::Hello { .. } => Err("already introduced".into()),
            Request::CreateGuild { name } => {
                let name = protocol::verify_name(&name).ok_or("bad server name")?;
                let guild = self.run(move |c| store::create_guild(c, &name)).await?;
                self.broadcast(&Event::Guild { guild });
                Ok(())
            }
            Request::CreateChannel { guild, name, kind } => {
                let name = protocol::verify_name(&name).ok_or("bad channel name")?;
                let channel = self.run(move |c| store::create_channel(c, guild, &name, kind)).await?;
                self.broadcast(&Event::Channel { channel });
                Ok(())
            }
            Request::History { channel } => {
                let messages = self.run(move |c| store::read_history(c, channel)).await?;
                self.reply(id, Event::History { channel, messages });
                Ok(())
            }
            Request::Say { channel, body } => {
                let body = protocol::verify_body(&body).ok_or("bad message")?;
                let author = name.to_owned();
                let at = measure_now();
                let message =
                    self.run(move |c| store::insert_message(c, channel, &author, &body, at)).await?;
                self.broadcast(&Event::Message { message });
                Ok(())
            }
            Request::JoinVoice { channel } => {
                let found = self.run(move |c| store::find_channel(c, channel)).await?;
                if found.map(|channel| channel.kind) != Some(ChannelKind::Voice) {
                    return Err("not a voice channel".into());
                }
                self.move_voice(id, Some(channel))
            }
            Request::LeaveVoice => self.move_voice(id, None),
        }
    }

    async fn run<T, F>(&self, job: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&mut rusqlite::Connection) -> store::StoreResult<T> + Send + 'static,
    {
        self.store.run(job).await.map_err(|error| match error {
            StoreError::Refused(reason) => reason.to_owned(),
            other => {
                eprintln!("store failed: {other}");
                "internal error".to_owned()
            }
        })
    }

    /// ボイスチャンネルを移り、出た側と入った側の顔ぶれを全員へ知らせる。
    fn move_voice(&self, id: u32, target: Option<i64>) -> Result<(), String> {
        let previous = {
            let mut members = self.lock();
            if let Some(channel) = target {
                let occupied = members.values().filter(|m| m.voice == Some(channel)).count();
                if occupied >= MAX_VOICE_MEMBERS {
                    return Err("the voice channel is full".into());
                }
            }
            let member = members.get_mut(&id).ok_or("gone")?;
            std::mem::replace(&mut member.voice, target)
        };
        for channel in [previous, target].into_iter().flatten() {
            let state = self.collect_voice_state(channel);
            self.broadcast(&Event::Voice(state));
        }
        Ok(())
    }

    fn leave(&self, id: u32) {
        let removed = self.lock().remove(&id);
        if let Some(channel) = removed.and_then(|member| member.voice) {
            let state = self.collect_voice_state(channel);
            self.broadcast(&Event::Voice(state));
        }
    }

    fn collect_voice_state(&self, channel: i64) -> VoiceState {
        let members = self.lock();
        let mut present: Vec<Participant> = members
            .iter()
            .filter(|(_, member)| member.voice == Some(channel))
            .map(|(id, member)| Participant { id: *id, name: member.name.clone() })
            .collect();
        present.sort_by_key(|participant| participant.id);
        VoiceState { channel, members: present }
    }

    fn collect_voice_states(&self) -> Vec<VoiceState> {
        let mut channels: Vec<i64> = self.lock().values().filter_map(|m| m.voice).collect();
        channels.sort_unstable();
        channels.dedup();
        channels.into_iter().map(|channel| self.collect_voice_state(channel)).collect()
    }

    fn reply(&self, id: u32, event: Event) {
        let frame: Arc<[u8]> = protocol::encode_event(&event).into();
        let members = self.lock();
        if let Some(member) = members.get(&id) {
            deliver(member, frame);
        }
    }

    fn broadcast(&self, event: &Event) {
        let frame: Arc<[u8]> = protocol::encode_event(event).into();
        for member in self.lock().values() {
            deliver(member, Arc::clone(&frame));
        }
    }

    /// 同じボイスチャンネルにいる、自分以外の人。
    fn collect_voice_peers(&self, id: u32) -> Vec<(Arc<Session>, Outbox)> {
        let members = self.lock();
        let Some(channel) = members.get(&id).and_then(|member| member.voice) else {
            return Vec::new();
        };
        members
            .iter()
            .filter(|(other, member)| **other != id && member.voice == Some(channel))
            .map(|(_, member)| (Arc::clone(&member.session), member.video.clone()))
            .collect()
    }

    /// 音声のデータグラムを同じチャンネルの他の人へ配る。
    async fn relay_audio(self: Arc<Self>, id: u32, session: Arc<Session>) {
        while let Ok(mut packet) = session.read_datagram().await {
            if !protocol::stamp_sender(&mut packet, KIND_AUDIO, id) {
                continue;
            }
            for (peer, _) in self.collect_voice_peers(id) {
                // 大きすぎる・相手が受けないものは落ちるだけ。音声は落ちてよい。
                let _ = peer.send_datagram(&packet);
            }
        }
    }

    /// 映像のストリームを 1 本ずつ読み切り、同じチャンネルの他の人の待ち行列へ積む。
    async fn relay_video(self: Arc<Self>, id: u32, session: Arc<Session>) {
        while let Ok(mut receive) = session.accept_uni().await {
            let hub = Arc::clone(&self);
            drop(tokio::spawn(async move {
                let Ok(mut frame) = receive.read_to_end(MAX_VIDEO_FRAME).await else {
                    return;
                };
                if !protocol::stamp_sender(&mut frame, KIND_VIDEO, id) {
                    return;
                }
                let frame: Arc<[u8]> = frame.into();
                for (_, video) in hub.collect_voice_peers(id) {
                    // 溢れたら落とす。受け手は次のキーフレームで追いつく。
                    let _ = video.try_send(Arc::clone(&frame));
                }
            }));
        }
    }
}

/// 知らせを 1 人の待ち行列へ積む。溢れたら、その人は読めていないので切る。
fn deliver(member: &Member, frame: Arc<[u8]>) {
    if let Err(mpsc::error::TrySendError::Full(_)) = member.events.try_send(frame) {
        let session = Arc::clone(&member.session);
        drop(tokio::spawn(async move {
            let _ = session.close(CLOSE_MISBEHAVED, "too slow").await;
        }));
    }
}

/// 最初の双方向ストリームを受け取り、名乗りを読む。
async fn wait_for_hello(session: &Session) -> Option<(SendStream, apus::RecvStream, String)> {
    let (send, mut receive) = timeout(HELLO_DEADLINE, session.accept_bi()).await.ok()?.ok()?;
    match timeout(HELLO_DEADLINE, protocol::read_request(&mut receive)).await {
        Ok(Ok(Request::Hello { name })) => Some((send, receive, protocol::verify_name(&name)?)),
        _ => None,
    }
}

/// 制御ストリームへ知らせを書き続ける。
async fn write_events(mut send: SendStream, mut inbox: mpsc::Receiver<Arc<[u8]>>) {
    while let Some(frame) = inbox.recv().await {
        if send.write_all(&frame).await.is_err() {
            return;
        }
    }
}

/// 映像フレームを 1 枚ずつ、こちらから開いた単方向ストリームで送る。
async fn write_video(session: Arc<Session>, mut inbox: mpsc::Receiver<Arc<[u8]>>) {
    while let Some(frame) = inbox.recv().await {
        let sent = timeout(WRITE_DEADLINE, session.send_uni(&frame)).await;
        if !matches!(sent, Ok(Ok(()))) && !session.is_ready() {
            return;
        }
    }
}

fn measure_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_millis() as i64)
}
