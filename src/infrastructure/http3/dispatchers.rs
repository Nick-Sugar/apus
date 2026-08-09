//! 1 本の QUIC 接続の上で、受信したものをセッションごとに振り分ける。
//!
//! quinn の `read_datagram` と `accept_uni` / `accept_bi` は接続に 1 つしかない。
//! 複数のセッションが同じ接続を共有する以上、それぞれが直接呼ぶわけにはいかない。
//! 呼べてしまうと、あるセッションが読んだ他セッション宛のものが失われる。
//!
//! そこで受信口は駆動役 1 つに集約し、宛先ごとのキューへ配る。
//!
//! ```text
//!   quinn::Connection
//!        │  read_datagram / accept_uni / accept_bi
//!        ▼
//!   Dispatcher ──┬─► セッション A のキュー
//!                ├─► セッション B のキュー
//!                └─► HTTP/3 の制御ストリーム (GOAWAY など)
//! ```
//!
//! # セッション登録より前に届くもの
//!
//! サーバ側では、クライアントが CONNECT を送った直後に WebTransport ストリームを
//! 開いてくることがある。こちらが受け入れを決める前に届くので、宛先が未登録の
//! ストリームは一定数まで保留する (draft-ietf-webtrans-http3 §4.2)。データグラムは
//! 順序も到達も保証しないものなので、保留せず捨てる。

use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::domain::values::session_ids::SessionId;
use crate::infrastructure::codecs::http3_frames::{
    WEBTRANSPORT_BIDIRECTIONAL_SIGNAL, frame_types, stream_types,
};
use crate::infrastructure::http3::readers::{read_frame, read_var_int};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// 宛先が未登録のまま保留できるストリーム数。
///
/// 上限を置くのは、存在しないセッション宛のストリームを送り続けられると
/// こちらのメモリを相手が自由に消費できるため。
pub const MAX_PENDING_STREAMS: usize = 32;

/// セッション 1 つが溜められるデータグラムの数。
///
/// **ここだけは上限が要る。** 応用が `read_datagram` を呼ばない間、相手は送るだけで
/// こちらのメモリを伸ばせる。quinn の受信バッファは有界だが、駆動役がそこから
/// 吸い出して積むので効かない。データグラムは元々到達を保証しないので、溢れたら
/// 捨てるのが筋。ストリームの 2 本は QUIC の同時ストリーム上限で頭打ちになる
/// (受け取っても閉じるまで枠は空かない)。
pub const MAX_QUEUED_DATAGRAMS: usize = 64;

// ストリームの型を待つのに**期限は置かない。**
//
// 置きたくなる。型を送らずに開くだけの相手が、接続あたりのストリーム上限ぶん
// タスクを居座らせられるため。だが**開いたまま黙っているのは正当**で、相手は
// 後から書いてよい。期限で `STOP_SENDING` を返すと、正当なストリームを潰す。
//
// 実測 (Chromium 141): 期限を 10 秒にすると接続の約 10 秒後に、3 秒にすると
// 約 3 秒後に、ブラウザが `Connection lost` で落ちた。どの経路で落ちるかは
// 操作の間隔で動き、経路には依存しなかった。
//
// 居座る数は QUIC の同時ストリーム上限 (単方向 64・双方向 64) で既に頭打ち。
// 待ちごとの資源は未来 1 つと受信ハンドル 1 つで、そこが本来の防波堤。

/// 双方向ストリームの組。
pub type BidirectionalStream = (quinn::SendStream, quinn::RecvStream);

/// セッション 1 つぶんの受信キュー (送る側)。
struct SessionInbox {
    datagrams: mpsc::Sender<Vec<u8>>,
    bidirectional: mpsc::UnboundedSender<BidirectionalStream>,
    unidirectional: mpsc::UnboundedSender<quinn::RecvStream>,
}

/// セッション 1 つぶんの受信キュー (受け取る側)。
#[derive(Debug)]
pub struct SessionInboxReader {
    /// このセッション宛のデータグラム。溢れたぶんは届かない。
    pub datagrams: mpsc::Receiver<Vec<u8>>,
    /// このセッションに属する双方向ストリーム。
    pub bidirectional: mpsc::UnboundedReceiver<BidirectionalStream>,
    /// このセッションに属する単方向ストリーム。
    pub unidirectional: mpsc::UnboundedReceiver<quinn::RecvStream>,
}

/// 宛先が未登録のまま保留しているストリーム。
enum PendingStream {
    Bidirectional(SessionId, BidirectionalStream),
    Unidirectional(SessionId, quinn::RecvStream),
}

impl PendingStream {
    /// 宛先のセッション ID を返す。
    const fn to_session_id(&self) -> SessionId {
        match self {
            Self::Bidirectional(id, _) | Self::Unidirectional(id, _) => *id,
        }
    }
}

/// 接続全体で共有する振り分け表。
#[derive(Default)]
struct Routes {
    inboxes: HashMap<SessionId, SessionInbox>,
    pending: Vec<PendingStream>,
    /// 拡張 CONNECT を運ぶ双方向ストリームの受け口。サーバ側だけが用意する。
    requests: Option<mpsc::UnboundedSender<BidirectionalStream>>,
}

/// 接続の受信を一手に引き受ける。
#[derive(Clone)]
pub struct Dispatcher {
    routes: Arc<Mutex<Routes>>,
    goaway: Arc<Mutex<Option<u64>>>,
    /// 制御ストリームの席が埋まっているか。接続に 1 本だけ。
    control_taken: Arc<AtomicBool>,
    /// QPACK エンコーダストリームの席。接続に 1 本だけ (RFC 9204 §4.2)。
    qpack_encoder_taken: Arc<AtomicBool>,
    /// QPACK デコーダストリームの席。接続に 1 本だけ。
    qpack_decoder_taken: Arc<AtomicBool>,
}

impl core::fmt::Debug for Dispatcher {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Dispatcher")
            .field("goaway", &self.peek_goaway())
            .finish_non_exhaustive()
    }
}

impl Dispatcher {
    /// 空の振り分け表を作る。
    pub fn new() -> Self {
        Self {
            routes: Arc::new(Mutex::new(Routes::default())),
            goaway: Arc::new(Mutex::new(None)),
            control_taken: Arc::new(AtomicBool::new(false)),
            qpack_encoder_taken: Arc::new(AtomicBool::new(false)),
            qpack_decoder_taken: Arc::new(AtomicBool::new(false)),
        }
    }

    /// セッションを登録し、受信キューを返す。
    ///
    /// 登録より前に届いて保留されていたストリームは、ここでまとめて流し込む。
    pub fn register(&self, session_id: SessionId) -> SessionInboxReader {
        let (datagram_sender, datagrams) = mpsc::channel(MAX_QUEUED_DATAGRAMS);
        let (bidirectional_sender, bidirectional) = mpsc::unbounded_channel();
        let (unidirectional_sender, unidirectional) = mpsc::unbounded_channel();
        let inbox = SessionInbox {
            datagrams: datagram_sender,
            bidirectional: bidirectional_sender,
            unidirectional: unidirectional_sender,
        };

        let Ok(mut routes) = self.routes.lock() else {
            return SessionInboxReader { datagrams, bidirectional, unidirectional };
        };
        routes.inboxes.insert(session_id, inbox);
        release_pending(&mut routes, session_id);
        SessionInboxReader { datagrams, bidirectional, unidirectional }
    }

    /// 拡張 CONNECT を運ぶ双方向ストリームを受け取る口を用意する。
    ///
    /// サーバ側だけが呼ぶ。用意しなければ、WebTransport でない双方向ストリームは
    /// 捨てられる。HTTP/3 ではサーバから双方向ストリームを開けないため、
    /// クライアント側でこれを用意する意味はない。
    pub fn accept_requests(&self) -> mpsc::UnboundedReceiver<BidirectionalStream> {
        let (sender, receiver) = mpsc::unbounded_channel();
        if let Ok(mut routes) = self.routes.lock() {
            routes.requests = Some(sender);
        }
        receiver
    }

    /// 確立時に受け取ってしまったストリームを引き取る。
    ///
    /// SETTINGS を読む都合で、ディスパッチャが回り出す前に何本か受け取っている。
    /// それらをここで本来の扱いに戻す。
    pub fn adopt(
        &self,
        control: quinn::RecvStream,
        mut early: mpsc::UnboundedReceiver<(u64, quinn::RecvStream)>,
    ) {
        // 制御ストリームの席はここで埋まる。以後に来るものは 2 本目。
        let _ = self.claim_control_stream();
        let dispatcher = self.clone();
        tokio::spawn(async move {
            drain_control_stream(&dispatcher, control).await;
        });
        // 受け口を持ち続ける。確立の時点でまだ型を書いていないストリームも、
        // 後から型が読めた時点でここへ流れてくる。
        let dispatcher = self.clone();
        drop(tokio::spawn(async move {
            while let Some((stream_type, receiver)) = early.recv().await {
                tokio::spawn(route_unidirectional(dispatcher.clone(), stream_type, receiver));
            }
        }));
    }

    /// セッションの登録を解除する。以後そのセッション宛は捨てられる。
    pub fn unregister(&self, session_id: SessionId) {
        if let Ok(mut routes) = self.routes.lock() {
            routes.inboxes.remove(&session_id);
            routes.pending.retain(|stream| stream.to_session_id() != session_id);
        }
    }

    /// 登録されているセッション数を返す。
    pub fn count_sessions(&self) -> usize {
        self.routes.lock().map_or(0, |routes| routes.inboxes.len())
    }

    /// 相手から GOAWAY を受け取っていればその識別子を返す。
    pub fn peek_goaway(&self) -> Option<u64> {
        self.goaway.lock().ok().and_then(|goaway| *goaway)
    }

    /// 制御ストリームの席を取る。既に埋まっていれば [`false`]。
    ///
    /// 制御ストリームは接続に 1 本 (RFC 9114 §6.2.1)。確立時に読んだぶんは
    /// [`Dispatcher::adopt`] が席を埋めるので、ここへ来るのは 2 本目以降。
    fn claim_control_stream(&self) -> bool {
        !self.control_taken.swap(true, Ordering::Relaxed)
    }

    /// QPACK ストリームの席を取る。既に埋まっていれば [`false`]。
    ///
    /// エンコーダとデコーダで別々に数える。RFC 9204 §4.2 はどちらも接続に
    /// 1 本と定める。
    fn claim_qpack_stream(&self, stream_type: u64) -> bool {
        let taken = if stream_type == stream_types::QPACK_ENCODER {
            &self.qpack_encoder_taken
        } else {
            &self.qpack_decoder_taken
        };
        !taken.swap(true, Ordering::Relaxed)
    }

    /// GOAWAY を記録する。
    ///
    /// 識別子は増えてはならない (RFC 9114 §5.2)。増えたら `H3_ID_ERROR` に
    /// あたる違反なので、記録せず捨てる。上げ直しを受け入れると、一度
    /// 「開くな」と言われた範囲が後から緩む。
    fn record_goaway(&self, identifier: u64) {
        let Ok(mut goaway) = self.goaway.lock() else {
            return;
        };
        if goaway.is_some_and(|previous| identifier > previous) {
            return;
        }
        *goaway = Some(identifier);
    }

    /// データグラムを宛先へ配る。宛先が無いか、溜まりすぎていれば捨てる。
    ///
    /// 待たずに捨てるのが要点。ここで待つと駆動役が止まり、他のセッション宛や
    /// ストリームの受け取りまで巻き添えになる。捨てても仕様の範囲内で、
    /// データグラムは元々落ちるもの (RFC 9221)。
    fn deliver_datagram(&self, session_id: SessionId, payload: Vec<u8>) {
        let Ok(routes) = self.routes.lock() else {
            return;
        };
        let Some(inbox) = routes.inboxes.get(&session_id) else {
            return;
        };
        let _ = inbox.datagrams.try_send(payload);
    }

    /// HTTP リクエストを運ぶ双方向ストリームをサーバ側の受け口へ渡す。
    ///
    /// `frame_type` は信号値の判定で読んでしまった最初の可変長整数。拡張 CONNECT は
    /// HEADERS フレーム (型 `0x01`) で始まるので、それ以外はここで捨てる。
    fn deliver_request(
        &self,
        frame_type: u64,
        sender: quinn::SendStream,
        receiver: quinn::RecvStream,
    ) {
        if frame_type != frame_types::HEADERS {
            return;
        }
        let Ok(routes) = self.routes.lock() else {
            return;
        };
        let Some(requests) = routes.requests.as_ref() else {
            return;
        };
        let _ = requests.send((sender, receiver));
    }

    /// ストリームを宛先へ配る。宛先が未登録なら保留する。
    fn deliver_stream(&self, stream: PendingStream) {
        let Ok(mut routes) = self.routes.lock() else {
            return;
        };
        let session_id = stream.to_session_id();
        let Some(inbox) = routes.inboxes.get(&session_id) else {
            park_pending(&mut routes, stream);
            return;
        };
        match stream {
            PendingStream::Bidirectional(_, pair) => {
                let _ = inbox.bidirectional.send(pair);
            }
            PendingStream::Unidirectional(_, receiver) => {
                let _ = inbox.unidirectional.send(receiver);
            }
        }
    }
}

impl Default for Dispatcher {
    fn default() -> Self {
        Self::new()
    }
}

/// 保留していたストリームのうち、登録されたセッション宛のものを流し込む。
///
/// `retain` では所有権を取り出せないので、対象を抜き出してから配る。
fn release_pending(routes: &mut Routes, session_id: SessionId) {
    let mut released = Vec::new();
    let mut index = 0;
    while index < routes.pending.len() {
        if routes.pending[index].to_session_id() == session_id {
            released.push(routes.pending.remove(index));
        } else {
            index += 1;
        }
    }
    let Some(inbox) = routes.inboxes.get(&session_id) else {
        return;
    };
    for stream in released {
        match stream {
            PendingStream::Bidirectional(_, pair) => {
                let _ = inbox.bidirectional.send(pair);
            }
            PendingStream::Unidirectional(_, receiver) => {
                let _ = inbox.unidirectional.send(receiver);
            }
        }
    }
}

/// 宛先が未登録のストリームを保留する。
fn park_pending(routes: &mut Routes, stream: PendingStream) {
    push_bounded(&mut routes.pending, stream, MAX_PENDING_STREAMS);
}

/// 上限に達していたら**新しいほうを**捨てる。
///
/// 古いほうを捨てると、存在しないセッション宛を上限ぶん送るだけで、先に届いていた
/// 正当な保留分を押し出せる。溢れさせるのは相手の自由なので、追い出せる側に
/// 回してはならない。
fn push_bounded<T>(queue: &mut Vec<T>, item: T, limit: usize) {
    if queue.len() >= limit {
        return;
    }
    queue.push(item);
}

/// 接続の受信を回し続ける。接続が閉じるまで戻らない。
///
/// 呼び出し側は [`tokio::spawn`] で回す。この関数が止まると、以後どのセッションも
/// 受信できなくなる。
pub async fn drive(connection: quinn::Connection, dispatcher: Dispatcher) {
    loop {
        tokio::select! {
            datagram = connection.read_datagram() => {
                let Ok(payload) = datagram else { return };
                route_datagram(&dispatcher, &payload);
            }
            stream = connection.accept_uni() => {
                let Ok(receiver) = stream else { return };
                tokio::spawn(classify_unidirectional(dispatcher.clone(), receiver));
            }
            stream = connection.accept_bi() => {
                let Ok(pair) = stream else { return };
                tokio::spawn(classify_bidirectional(dispatcher.clone(), pair));
            }
        }
    }
}

/// データグラムの宛先を見て配る。
fn route_datagram(dispatcher: &Dispatcher, payload: &[u8]) {
    let Ok(datagram) =
        crate::application::use_cases::receive_datagrams::read_datagram_payload(payload)
    else {
        // クォータストリーム ID が壊れているものは捨てる。
        return;
    };
    dispatcher.deliver_datagram(datagram.session_id, datagram.application_data.to_vec());
}

/// 単方向ストリームの型を読んで振り分ける。
///
/// 期限は置かない。理由は [`MAX_QUEUED_DATAGRAMS`] の下の注記を参照。
async fn classify_unidirectional(dispatcher: Dispatcher, mut receiver: quinn::RecvStream) {
    let Ok(stream_type) = read_var_int(&mut receiver).await else {
        return;
    };
    route_unidirectional(dispatcher, stream_type, receiver).await;
}

/// 型の分かった単方向ストリームを扱う。
///
/// WebTransport のものはセッションへ、HTTP/3 の重要なストリームは読み続け、
/// 知らない型は読み取りを中止する (RFC 9114 §6.2)。
async fn route_unidirectional(
    dispatcher: Dispatcher,
    stream_type: u64,
    receiver: quinn::RecvStream,
) {
    match stream_type {
        stream_types::WEBTRANSPORT_UNIDIRECTIONAL => {
            forward_web_transport_stream(&dispatcher, receiver).await;
        }
        stream_types::CONTROL => {
            // 制御ストリームは接続に 1 本だけ。2 本目は
            // `H3_STREAM_CREATION_ERROR` (RFC 9114 §6.2.1)。読み続けると、
            // 2 本目から来た GOAWAY を本物と取り違える。
            if dispatcher.claim_control_stream() {
                drain_control_stream(&dispatcher, receiver).await;
                return;
            }
            abort_reading(receiver);
        }
        stream_types::QPACK_ENCODER | stream_types::QPACK_DECODER => {
            // 各 1 本だけ。2 本目は `H3_STREAM_CREATION_ERROR`
            // (RFC 9204 §4.2)。資源としては単方向ストリームの上限で頭打ちだが、
            // 数えていないと相手の構成の誤りを黙って受け入れることになる。
            if !dispatcher.claim_qpack_stream(stream_type) {
                abort_reading(receiver);
                return;
            }
            // 動的テーブルの容量を 0 で通知しているので、相手はここへ表の更新を
            // 送れない。閉じてはならないので読み捨て続ける。
            drain_quietly(receiver).await;
        }
        _ => {
            // 知らない型は読み取りを中止してよい。放置すると、GREASE ストリームを
            // 開き続けるだけでこちらの資源を握られる。
            abort_reading(receiver);
        }
    }
}

/// WebTransport の単方向ストリームを宛先セッションへ渡す。
async fn forward_web_transport_stream(dispatcher: &Dispatcher, mut receiver: quinn::RecvStream) {
    let Some(session_id) = read_session_id(&mut receiver).await else {
        return;
    };
    dispatcher.deliver_stream(PendingStream::Unidirectional(session_id, receiver));
}

/// 双方向ストリームを振り分ける。
///
/// 先頭の可変長整数が WebTransport の信号値ならセッションへ、そうでなければ
/// HTTP リクエストとしてサーバ側の受け口へ渡す。信号値を読むために 1 つ消費して
/// しまうので、リクエスト側にはその値を書き戻したうえで渡すことはせず、
/// 拡張 CONNECT の読み手が最初から読める形にする。
async fn classify_bidirectional(dispatcher: Dispatcher, pair: BidirectionalStream) {
    let (sender, mut receiver) = pair;
    let Ok(signal) = read_var_int(&mut receiver).await else {
        return;
    };
    if signal == WEBTRANSPORT_BIDIRECTIONAL_SIGNAL {
        let Some(session_id) = read_session_id(&mut receiver).await else {
            return;
        };
        dispatcher.deliver_stream(PendingStream::Bidirectional(session_id, (sender, receiver)));
        return;
    }
    dispatcher.deliver_request(signal, sender, receiver);
}

/// 見出しのセッション ID を読む。
async fn read_session_id(receiver: &mut quinn::RecvStream) -> Option<SessionId> {
    let raw = read_var_int(receiver).await.ok()?;
    let stream_id = crate::domain::values::stream_ids::StreamId::try_from_u64(raw).ok()?;
    SessionId::try_from_stream_id(stream_id).ok()
}

/// 相手の制御ストリームを読み続ける。SETTINGS の後は GOAWAY だけを見る。
async fn drain_control_stream(dispatcher: &Dispatcher, mut receiver: quinn::RecvStream) {
    while let Ok((frame_type, payload)) = read_frame(&mut receiver).await {
        if frame_type != frame_types::GOAWAY {
            // SETTINGS は確立時に読み終えている。それ以外は解釈しない。
            continue;
        }
        if let Ok(identifier) = read_goaway_identifier(&payload) {
            dispatcher.record_goaway(identifier);
        }
    }
}

/// GOAWAY のペイロードから識別子を読む。
fn read_goaway_identifier(payload: &[u8]) -> Result<u64> {
    let mut reader = crate::infrastructure::codecs::buffers::Reader::new(payload);
    let identifier = reader.read_var_int()?.to_u64();
    if !reader.is_empty() {
        return Err(Error::Http3(Http3ErrorCode::FrameError));
    }
    Ok(identifier)
}

/// 中身を読み捨てながらストリームを開いたままにする。
async fn drain_quietly(mut receiver: quinn::RecvStream) {
    let mut scratch = [0u8; 256];
    while receiver.read(&mut scratch).await.map(|read| read.is_some()).unwrap_or(false) {}
}

/// 知らない型のストリームの読み取りを中止する (RFC 9114 §6.2)。
fn abort_reading(mut receiver: quinn::RecvStream) {
    let code = u32::try_from(Http3ErrorCode::StreamCreationError.to_u64()).unwrap_or(0);
    let _ = receiver.stop(code.into());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_session_id(quarter: u64) -> SessionId {
        SessionId::try_from_quarter_id(quarter).expect("client bidi")
    }

    #[test]
    fn starts_with_no_sessions_and_no_goaway() {
        let dispatcher = Dispatcher::new();
        assert_eq!(dispatcher.count_sessions(), 0);
        assert_eq!(dispatcher.peek_goaway(), None);
    }

    #[test]
    fn tracks_registered_sessions() {
        let dispatcher = Dispatcher::new();
        let _first = dispatcher.register(make_session_id(0));
        let _second = dispatcher.register(make_session_id(1));
        assert_eq!(dispatcher.count_sessions(), 2);

        dispatcher.unregister(make_session_id(0));
        assert_eq!(dispatcher.count_sessions(), 1);
    }

    #[tokio::test]
    async fn delivers_a_datagram_to_its_own_session() {
        let dispatcher = Dispatcher::new();
        let mut first = dispatcher.register(make_session_id(0));
        let mut second = dispatcher.register(make_session_id(1));

        // クォータ ID 0 宛。
        route_datagram(&dispatcher, &[0x00, b'a']);
        // クォータ ID 1 宛。
        route_datagram(&dispatcher, &[0x01, b'b']);

        assert_eq!(first.datagrams.recv().await.expect("delivered"), b"a");
        assert_eq!(second.datagrams.recv().await.expect("delivered"), b"b");
    }

    #[tokio::test]
    async fn drops_a_datagram_for_an_unregistered_session() {
        let dispatcher = Dispatcher::new();
        let mut inbox = dispatcher.register(make_session_id(0));
        route_datagram(&dispatcher, &[0x09, b'x']);
        route_datagram(&dispatcher, &[0x00, b'y']);

        // 未登録宛は捨てられ、自分宛だけが届く。
        assert_eq!(inbox.datagrams.recv().await.expect("delivered"), b"y");
    }

    #[test]
    fn drops_a_datagram_whose_prefix_is_malformed() {
        let dispatcher = Dispatcher::new();
        let _inbox = dispatcher.register(make_session_id(0));
        // 空のペイロードにはクォータストリーム ID が無い。
        route_datagram(&dispatcher, &[]);
    }

    #[test]
    fn records_the_first_goaway() {
        let dispatcher = Dispatcher::new();
        dispatcher.record_goaway(12);
        assert_eq!(dispatcher.peek_goaway(), Some(12));
    }

    #[test]
    fn reads_a_goaway_identifier() {
        assert_eq!(read_goaway_identifier(&[0x0c]).expect("valid"), 12);
        // 余分なバイトが付いていれば不正。
        assert!(read_goaway_identifier(&[0x0c, 0x00]).is_err());
        assert!(read_goaway_identifier(&[]).is_err());
    }

    #[test]
    fn caps_a_bounded_queue_and_drops_the_newest() {
        // 保留の上限そのもの。積み過ぎは、存在しないセッション宛のストリームを
        // 送り続けるだけでこちらの資源を握られる経路になる。
        let mut queue = Vec::new();
        for value in 0..MAX_PENDING_STREAMS + 3 {
            push_bounded(&mut queue, value, MAX_PENDING_STREAMS);
        }
        assert_eq!(queue.len(), MAX_PENDING_STREAMS);
        // **先に届いたものを残す。** 古いほうを捨てると、上限ぶん送りつけるだけで
        // 正当な保留分を押し出せる。溢れさせるのは相手の自由なので、押し出せる
        // 側に回してはならない。
        assert_eq!(queue[0], 0, "the first arrival must survive the flood");
        assert_eq!(queue[MAX_PENDING_STREAMS - 1], MAX_PENDING_STREAMS - 1);
    }

    #[test]
    fn refuses_to_raise_a_recorded_goaway() {
        // RFC 9114 §5.2 は識別子の増加を H3_ID_ERROR と定める。上げ直しを
        // 受け入れると、一度「開くな」と言われた範囲が後から緩む。
        let dispatcher = Dispatcher::new();
        dispatcher.record_goaway(8);
        assert_eq!(dispatcher.peek_goaway(), Some(8));

        dispatcher.record_goaway(4);
        assert_eq!(dispatcher.peek_goaway(), Some(4), "narrowing is allowed");

        dispatcher.record_goaway(64);
        assert_eq!(dispatcher.peek_goaway(), Some(4), "widening must be ignored");
    }

    #[test]
    fn gives_the_control_stream_seat_to_the_first_claimant_only() {
        // 制御ストリームは接続に 1 本 (RFC 9114 §6.2.1)。2 本目から来た GOAWAY を
        // 本物と取り違えない。
        let dispatcher = Dispatcher::new();
        assert!(dispatcher.claim_control_stream());
        assert!(!dispatcher.claim_control_stream());
    }

    #[test]
    fn keeps_a_queue_below_the_limit_intact() {
        let mut queue = Vec::new();
        push_bounded(&mut queue, 1, 4);
        push_bounded(&mut queue, 2, 4);
        assert_eq!(queue, vec![1, 2]);
    }
}
