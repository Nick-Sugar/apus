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
    RESERVED_FRAME_TYPES, WEBTRANSPORT_BIDIRECTIONAL_SIGNAL, frame_types, stream_types,
};
use crate::infrastructure::http3::connect_requests::skip_to_headers;
use crate::infrastructure::http3::readers::{discard_raw, read_frame_body_within, read_var_int};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// 宛先が未登録のまま保留できるストリーム数。
///
/// 上限を置くのは、存在しないセッション宛のストリームを送り続けられると
/// こちらのメモリを相手が自由に消費できるため。
pub const MAX_PENDING_STREAMS: usize = 32;

/// 保留の上限を超えたストリームを打ち切る符号 (draft-ietf-webtrans-http3-16 §9.5)。
///
/// 同 §4.6: 上限を超えたら "a stream MUST be closed by sending a RESET_STREAM
/// and/or STOP_SENDING with the WT_BUFFERED_STREAM_REJECTED error code."
/// 応用の符号ではないので、`WT_APPLICATION_ERROR` の範囲へは写さず素のまま出す。
const WT_BUFFERED_STREAM_REJECTED: u64 = 0x3994_bd84;

/// 終わったセッション宛のストリームを打ち切る符号 (同 §9.5)。
///
/// 同 §6: "WT_SESSION_GONE is a protocol-level error code rather than an
/// application error code"。これも写さず素のまま出す。
const WT_SESSION_GONE: u64 = 0x170d_7b68;

/// 終わったセッションとして覚えておく ID の数。
///
/// 終わったセッション宛に後から届いたストリームを保留に積まないための記録。
/// 生きているセッションは上限で数が決まるが、終わったものは接続が続くかぎり
/// 溜まり続けるので、ここにも上限が要る。
///
/// shortcut: 溢れたら古いものから忘れる。忘れた ID 宛のストリームは保留に戻るだけで
/// (それも [`MAX_PENDING_STREAMS`] で頭打ち)、正しさは崩れない。1 接続でこれを
/// 超えるセッションを畳む応用が出たら、生きている ID と判定待ちの ID の補集合で
/// 表す形に替える。
const MAX_RETIRED_SESSIONS: usize = 1024;

/// 要求ストリームで、HEADERS より前の知らないフレームを読み飛ばすのに待つ上限。
///
/// ストリームの型を待つところに期限は置かない (下の注記)。ここは違う — 相手は
/// フレームを送って要求を始めている。HEADERS が最初に来れば待ちは起きない。
/// 拡張 CONNECT の読み取りに置いた `REQUEST_DEADLINE` と同じ 10 秒にする。
const REQUEST_PREAMBLE_DEADLINE: core::time::Duration = core::time::Duration::from_secs(10);

/// 制御ストリームで受け取ってはならないフレーム型 (RFC 9114 §7.2)。
///
/// 順に DATA (§7.2.1)、HEADERS (§7.2.2)、PUSH_PROMISE (§7.2.5)。どれも
/// 「制御ストリームで受け取ったら `H3_FRAME_UNEXPECTED` の接続エラーとして扱わ
/// なければならない」と定められている。
///
/// **読み飛ばしてはならない。** 同 §9 の「知らないフレームは無視してよい」は
/// これらを除く。黙って通すと、要求ストリーム用のフレームを制御ストリームへ流す
/// 壊れた相手や中継を受け入れることになる。
///
/// SETTINGS はここに入れない。1 本目は確立時に読み終えているので、
/// [`drain_control_stream`] へ届く SETTINGS は必ず 2 本目 (§7.2.4) で、
/// 判定の理由が別になる。
///
/// `WT_STREAM` (0x41) も入れる。双方向ストリームの始端以外で受け取ったら
/// `H3_FRAME_UNEXPECTED` の接続エラー (draft-ietf-webtrans-http3-17 §4.3)。
const FRAMES_FORBIDDEN_ON_CONTROL: [u64; 4] = [
    frame_types::DATA,
    frame_types::HEADERS,
    frame_types::PUSH_PROMISE,
    WEBTRANSPORT_BIDIRECTIONAL_SIGNAL,
];

/// 要求ストリームの先頭で受け取ってはならないフレーム型。
///
/// [`FRAMES_FORBIDDEN_ON_CONTROL`] の裏返し。どれも「そのストリームで受け取ったら
/// 接続エラーとして扱わなければならない」と定められている (RFC 9114)。
///
/// - `DATA` — HEADERS より前の DATA は不正なフレーム列 (§4.1)。
/// - `CANCEL_PUSH` (§7.2.3)、`SETTINGS` (§7.2.4)、`GOAWAY` (§7.2.6)、
///   `MAX_PUSH_ID` (§7.2.7) — いずれも制御ストリームにしか載らない。
/// - `PUSH_PROMISE` (§7.2.5) — サーバが受け取ってはならない。本クレートは
///   `MAX_PUSH_ID` を 1 度も送らないので、どちらの役でも受け取れば違反。
/// - `WT_STREAM` (0x41) — "other than as the very first bytes sent by the
///   initiator of a bidirectional stream" は `H3_FRAME_UNEXPECTED`
///   (draft-ietf-webtrans-http3-17 §4.3。-16 までは `H3_FRAME_ERROR`)。始端の
///   0x41 は [`classify_bidirectional`] が先に取るので、ここへ来るのは途中のもの
///   — GREASE の後ろ、HEADERS の後ろ、自分が開いた CONNECT ストリームの応答。
///
/// **要求ストリームの型は [`read_frame`] を通らない。** 双方向ストリームの
/// 振り分けは WebTransport の信号値かどうかを見るために先頭の可変長整数を自分で
/// 読むので、[`RESERVED_FRAME_TYPES`] を弾く判定がそこだけ効かない。読む場所が
/// 増えるたびに漏れる形なので、ここに置いて閉じる。
const FRAMES_FORBIDDEN_ON_REQUEST: [u64; 7] = [
    frame_types::DATA,
    frame_types::CANCEL_PUSH,
    frame_types::SETTINGS,
    frame_types::PUSH_PROMISE,
    frame_types::GOAWAY,
    frame_types::MAX_PUSH_ID,
    WEBTRANSPORT_BIDIRECTIONAL_SIGNAL,
];

/// セッション 1 つが溜められるデータグラムの数。
///
/// **ここだけは上限が要る。** 応用が `read_datagram` を呼ばない間、相手は送るだけで
/// こちらのメモリを伸ばせる。quinn の受信バッファは有界だが、駆動役がそこから
/// 吸い出して積むので効かない。データグラムは元々到達を保証しないので、溢れたら
/// 捨てるのが筋。ストリームの 2 本は QUIC の同時ストリーム上限で頭打ちになる
/// (受け取っても閉じるまで枠は空かない)。
///
/// 量を抑えるのは [`MAX_QUEUED_DATAGRAM_BYTES`] のほう。こちらは中身の小さい
/// データグラムを並べられたときの件数の歯止め。
pub const MAX_QUEUED_DATAGRAMS: usize = 1024;

/// 接続 1 つで溜められるデータグラムの合計バイト数。セッションを何本開かれても
/// 合計はこれを超えない。
///
/// quinn 自身のデータグラム受信バッファの既定 (1.25 MB) と同じにしてある。
/// **件数だけで絞っていたとき (64 通) は、駆動役が quinn から吸い出すせいで耐えられる
/// 量が quinn 単体の約 20 分の 1 に縮んでいた。** 1000 バイトを 20 万通並べると
/// quinn 単体は約 97% 届くのに、本クレートは約 83% だった。件数を上げるだけだと
/// 1 接続 16 セッションぶん掛け算になるので、量は接続でまとめて数える。
pub const MAX_QUEUED_DATAGRAM_BYTES: usize = 1_250_000;

/// 溜めているデータグラム 1 通。
///
/// **捨てられた時点で接続の予算へ戻す** — 読まれたときも、読まれないまま
/// セッションごと消えたときも。戻す場所を経路ごとに書くと漏れるので、所有物に
/// させる (`SessionRegistration` と同じ形)。
#[derive(Debug)]
pub struct QueuedDatagram {
    payload: Vec<u8>,
    charge: usize,
    budget: Arc<AtomicUsize>,
}

impl QueuedDatagram {
    /// 中身を取り出す。予算はこの値が落ちるときに戻る。
    pub fn into_payload(mut self) -> Vec<u8> {
        core::mem::take(&mut self.payload)
    }
}

impl Drop for QueuedDatagram {
    fn drop(&mut self) {
        self.budget.fetch_sub(self.charge, Ordering::AcqRel);
    }
}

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
    datagrams: mpsc::Sender<QueuedDatagram>,
    bidirectional: mpsc::UnboundedSender<BidirectionalStream>,
    unidirectional: mpsc::UnboundedSender<quinn::RecvStream>,
}

/// セッション 1 つぶんの受信キュー (受け取る側)。
#[derive(Debug)]
pub struct SessionInboxReader {
    /// このセッション宛のデータグラム。溢れたぶんは届かない。
    pub datagrams: mpsc::Receiver<QueuedDatagram>,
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
    /// 終わったセッション。ここ宛に届いたものは保留せず打ち切る。
    retired: VecDeque<SessionId>,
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
    /// 溜めているデータグラムの合計バイト数 ([`MAX_QUEUED_DATAGRAM_BYTES`])。
    datagram_bytes: Arc<AtomicUsize>,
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
            datagram_bytes: Arc::new(AtomicUsize::new(0)),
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
        connection: &quinn::Connection,
        control: quinn::RecvStream,
        mut early: mpsc::UnboundedReceiver<(u64, quinn::RecvStream)>,
    ) {
        // 制御ストリームの席はここで埋まる。以後に来るものは 2 本目。
        let _ = self.claim_control_stream();
        let dispatcher = self.clone();
        let owned = connection.clone();
        tokio::spawn(async move {
            drain_control_stream(owned, dispatcher, control).await;
        });
        // 受け口を持ち続ける。確立の時点でまだ型を書いていないストリームも、
        // 後から型が読めた時点でここへ流れてくる。
        let dispatcher = self.clone();
        let owned = connection.clone();
        drop(tokio::spawn(async move {
            while let Some((stream_type, receiver)) = early.recv().await {
                tokio::spawn(route_unidirectional(
                    owned.clone(),
                    dispatcher.clone(),
                    stream_type,
                    receiver,
                ));
            }
        }));
    }

    /// セッションの登録を解除し、終わったセッションとして覚える。
    ///
    /// 以後そのセッション宛のデータグラムは捨て、ストリームは `WT_SESSION_GONE` で
    /// 打ち切る。保留していたぶんも同じ符号で打ち切る。黙って落とすと quinn は
    /// 送信側を FIN で閉じ、相手には正常に書き終えたように見える。
    ///
    /// **登録していないセッションにも呼んでよい。** 拒否した要求 (4xx・5xx、
    /// GOAWAY 後の打ち切り) がそれで、相手は応答を読む前にそのセッション宛の
    /// ストリームを開いてよい (draft-ietf-webtrans-http3-16 §4.2)。呼ばれないと
    /// それらは接続が終わるまで保留に残る。
    pub fn unregister(&self, session_id: SessionId) {
        if let Ok(mut routes) = self.routes.lock() {
            routes.inboxes.remove(&session_id);
            retire_session(&mut routes, session_id);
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

    /// GOAWAY を記録する。畳むべきなら符号を返す。
    ///
    /// **識別子が増えたら接続エラー** (RFC 9114 §5.2)。同節は「以前に受け取った
    /// ものより大きい識別子を含む GOAWAY の受信は `H3_ID_ERROR` の接続エラーとして
    /// 扱わなければならない」と定める。記録せず捨てるだけでは足りない。捨てると、
    /// 一度「開くな」と言われた範囲を後から緩めようとする相手と通信を続けることに
    /// なり、仕様が接続を落とすよう定める形を黙って通す。
    fn record_goaway(&self, identifier: u64) -> core::result::Result<(), Http3ErrorCode> {
        let Ok(mut goaway) = self.goaway.lock() else {
            return Ok(());
        };
        if goaway.is_some_and(|previous| identifier > previous) {
            return Err(Http3ErrorCode::IdError);
        }
        *goaway = Some(identifier);
        Ok(())
    }

    /// データグラムを宛先へ配る。宛先が無いか、溜まりすぎていれば捨てる。
    ///
    /// 待たずに捨てるのが要点。ここで待つと駆動役が止まり、他のセッション宛や
    /// ストリームの受け取りまで巻き添えになる。捨てても仕様の範囲内で、
    /// データグラムは元々落ちるもの (RFC 9221)。
    ///
    /// 予算を取ってから写す。溢れて捨てるものは写さない。
    // 新しい stable は `fetch_update` を `try_update` へ改名して非推奨にしたが、
    // `try_update` は rust-version (1.87) に無い。上げるまでは旧名を使う。
    #[allow(deprecated)]
    fn deliver_datagram(&self, session_id: SessionId, payload: &[u8]) {
        let Ok(routes) = self.routes.lock() else {
            return;
        };
        let Some(inbox) = routes.inboxes.get(&session_id) else {
            return;
        };
        let charge = payload.len();
        // 取るのと判定を 1 つにする。読む側が並行して戻すので、分けると越えうる。
        let reserved = self.datagram_bytes.fetch_update(Ordering::AcqRel, Ordering::Acquire, |queued| {
            queued.checked_add(charge).filter(|total| *total <= MAX_QUEUED_DATAGRAM_BYTES)
        });
        if reserved.is_err() {
            return;
        }
        let datagram =
            QueuedDatagram { payload: payload.to_vec(), charge, budget: self.datagram_bytes.clone() };
        // 件数で溢れたら、返ってきた値が落ちて予算が戻る。
        let _ = inbox.datagrams.try_send(datagram);
    }

    /// 要求を受け取る口があるか。サーバ側だけが用意する。
    fn accepts_requests(&self) -> bool {
        self.routes.lock().is_ok_and(|routes| routes.requests.is_some())
    }

    /// HEADERS の直前まで読み進めた要求ストリームをサーバ側の受け口へ渡す。
    fn deliver_request(&self, sender: quinn::SendStream, receiver: quinn::RecvStream) {
        let Ok(routes) = self.routes.lock() else {
            return;
        };
        if let Some(requests) = routes.requests.as_ref() {
            let _ = requests.send((sender, receiver));
        }
    }

    /// ストリームを宛先へ配る。宛先が未登録なら保留し、終わっていれば打ち切る。
    fn deliver_stream(&self, stream: PendingStream) {
        let Ok(mut routes) = self.routes.lock() else {
            return;
        };
        let session_id = stream.to_session_id();
        let Some(inbox) = routes.inboxes.get(&session_id) else {
            if routes.retired.contains(&session_id) {
                // 二度と登録されない。保留すると接続が終わるまで枠を塞ぐ。
                reject_stream(stream, WT_SESSION_GONE);
                return;
            }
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

/// 保留していたストリームのうち、指定したセッション宛のものを抜き出す。
///
/// `retain` では所有権を取り出せないので、1 つずつ抜く。
fn take_pending(routes: &mut Routes, session_id: SessionId) -> Vec<PendingStream> {
    let mut taken = Vec::new();
    let mut index = 0;
    while index < routes.pending.len() {
        if routes.pending[index].to_session_id() == session_id {
            taken.push(routes.pending.remove(index));
        } else {
            index += 1;
        }
    }
    taken
}

/// 終わったセッションとして覚え、保留していたぶんを打ち切る。
///
/// 覚えておく数には上限を置く。理由は [`MAX_RETIRED_SESSIONS`]。
fn retire_session(routes: &mut Routes, session_id: SessionId) {
    for stream in take_pending(routes, session_id) {
        reject_stream(stream, WT_SESSION_GONE);
    }
    if routes.retired.contains(&session_id) {
        return;
    }
    if routes.retired.len() >= MAX_RETIRED_SESSIONS {
        routes.retired.pop_front();
    }
    routes.retired.push_back(session_id);
}

/// 保留していたストリームのうち、登録されたセッション宛のものを流し込む。
fn release_pending(routes: &mut Routes, session_id: SessionId) {
    let released = take_pending(routes, session_id);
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

/// 宛先が未登録のストリームを保留する。溢れたら `WT_BUFFERED_STREAM_REJECTED`。
///
/// 黙って落とすと quinn は送信側を FIN で閉じ、相手からは正常に書き終えたのと
/// 区別がつかない。draft-ietf-webtrans-http3-16 §4.6 は符号つきで閉じることを
/// 求める (MUST)。
fn park_pending(routes: &mut Routes, stream: PendingStream) {
    if let Some(overflow) = push_bounded(&mut routes.pending, stream, MAX_PENDING_STREAMS) {
        reject_stream(overflow, WT_BUFFERED_STREAM_REJECTED);
    }
}

/// 上限に達していたら**新しいほうを**積まずに返す。
///
/// 古いほうを捨てると、存在しないセッション宛を上限ぶん送るだけで、先に届いていた
/// 正当な保留分を押し出せる。溢れさせるのは相手の自由なので、追い出せる側に
/// 回してはならない。
fn push_bounded<T>(queue: &mut Vec<T>, item: T, limit: usize) -> Option<T> {
    if queue.len() >= limit {
        return Some(item);
    }
    queue.push(item);
    None
}

/// 保留できないストリームを、符号つきで打ち切る。
///
/// 双方向は送受の両方を、単方向は受信側を閉じる (§4.6 の "RESET_STREAM and/or
/// STOP_SENDING")。
fn reject_stream(stream: PendingStream, code: u64) {
    let code = quinn::VarInt::from_u64(code).unwrap_or(quinn::VarInt::from_u32(0));
    match stream {
        PendingStream::Bidirectional(_, (mut sender, mut receiver)) => {
            let _ = sender.reset(code);
            let _ = receiver.stop(code);
        }
        PendingStream::Unidirectional(_, mut receiver) => {
            let _ = receiver.stop(code);
        }
    }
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
                tokio::spawn(classify_unidirectional(
                    connection.clone(),
                    dispatcher.clone(),
                    receiver,
                ));
            }
            stream = connection.accept_bi() => {
                let Ok(pair) = stream else { return };
                tokio::spawn(classify_bidirectional(
                    connection.clone(),
                    dispatcher.clone(),
                    pair,
                ));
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
    dispatcher.deliver_datagram(datagram.session_id, datagram.application_data);
}

/// 単方向ストリームの型を読んで振り分ける。
///
/// 期限は置かない。理由は [`MAX_QUEUED_DATAGRAMS`] の下の注記を参照。
async fn classify_unidirectional(
    connection: quinn::Connection,
    dispatcher: Dispatcher,
    mut receiver: quinn::RecvStream,
) {
    let Ok(stream_type) = read_var_int(&mut receiver).await else {
        return;
    };
    route_unidirectional(connection, dispatcher, stream_type, receiver).await;
}

/// 型の分かった単方向ストリームを扱う。
///
/// WebTransport のものはセッションへ、HTTP/3 の重要なストリームは読み続け、
/// 知らない型は読み取りを中止する (RFC 9114 §6.2)。
///
/// **「1 本だけ」と定められた型の 2 本目は接続ごと畳む。** `STOP_SENDING` で
/// その 1 本を手放すのでは足りない。仕様はどちらも接続エラーと定めていて
/// (制御ストリームは §6.2.1、QPACK は RFC 9204 §4.2)、手放すだけだと違反した相手と
/// 通信を続けることになる。
async fn route_unidirectional(
    connection: quinn::Connection,
    dispatcher: Dispatcher,
    stream_type: u64,
    receiver: quinn::RecvStream,
) {
    match stream_type {
        stream_types::WEBTRANSPORT_UNIDIRECTIONAL => {
            forward_web_transport_stream(&dispatcher, receiver).await;
        }
        stream_types::CONTROL => {
            // 「制御ストリームは相手ごとに 1 本しか許されない。2 本目を受け取ったら
            // `H3_STREAM_CREATION_ERROR` の接続エラーとして扱わなければならない」
            // (RFC 9114 §6.2.1)。読み続けると、2 本目から来た GOAWAY を本物と
            // 取り違える。
            if !dispatcher.claim_control_stream() {
                close_connection(&connection, Http3ErrorCode::StreamCreationError);
                return;
            }
            drain_control_stream(connection, dispatcher, receiver).await;
        }
        stream_types::QPACK_ENCODER | stream_types::QPACK_DECODER => {
            // 「どちらのストリーム型も 2 本目を受け取ったら
            // `H3_STREAM_CREATION_ERROR` の接続エラーとして扱わなければならない」
            // (RFC 9204 §4.2)。資源としては単方向ストリームの上限で頭打ちだが、
            // 上限で足りることは、仕様が接続を落とすよう定めていることを変えない。
            if !dispatcher.claim_qpack_stream(stream_type) {
                close_connection(&connection, Http3ErrorCode::StreamCreationError);
                return;
            }
            if stream_type == stream_types::QPACK_ENCODER {
                refuse_encoder_instructions(&connection, receiver).await;
                return;
            }
            // デコーダストリームは黙って読み捨てる。こちらはエンコーダ命令を
            // 送らないが、Stream Cancellation (RFC 9204 §4.4.2) は相手が
            // ストリームをリセットしただけで正当に届く。厳しくすると正当な相手で落ちる。
            drain_quietly(&connection, receiver).await;
        }
        stream_types::PUSH => {
            // 「クライアントはプッシュストリームを送ってはならない。サーバは
            // プッシュストリームの受信を `H3_STREAM_CREATION_ERROR` の接続エラーと
            // して扱わなければならない」(RFC 9114 §6.2.2)。
            //
            // **クライアントの役でも違反になる。** 本クレートは `MAX_PUSH_ID` を
            // 1 度も送らないので許したプッシュ数は 0 で、どのプッシュ ID も上限
            // 超過 (同 §4.6)。どちらの役でも違反なので、役割で判定を分けない
            // (要求ストリームの `PUSH_PROMISE` と同じ理由)。
            close_connection(&connection, Http3ErrorCode::StreamCreationError);
        }
        _ => {
            // 知らない型は読み取りを中止してよい。放置すると、GREASE ストリームを
            // 開き続けるだけでこちらの資源を握られる。
            abort_reading(receiver);
        }
    }
}

/// HTTP/3 の接続エラーで QUIC 接続ごと閉じる (RFC 9114 §8.1)。
///
/// 制御ストリームや「1 本だけ」のストリームで起きた違反は接続エラーで、そのストリーム
/// 1 本の問題ではない。符号は QPACK の 0x0201 までなので `u32` に収まる。
///
/// **既に閉じている接続には触れない。** 重要ストリームの見張りは、相手の違反でも
/// 接続の正常終了でも同じように読み取り失敗で終わる。quinn は 2 度目の `close` を
/// 無視するが、無視されることに寄りかからない。先に決まった符号 (`SetupGuard` の
/// 理由や `ConnectionState::drop` の 0) を、後片付けの符号で上書きしようとしない。
pub(crate) fn close_connection(connection: &quinn::Connection, code: Http3ErrorCode) {
    if connection.close_reason().is_some() {
        return;
    }
    let value = u32::try_from(code.to_u64()).unwrap_or(0);
    connection.close(value.into(), b"http/3 connection error");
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
async fn classify_bidirectional(
    connection: quinn::Connection,
    dispatcher: Dispatcher,
    pair: BidirectionalStream,
) {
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
    route_request(&connection, &dispatcher, signal, sender, receiver).await;
}

/// WebTransport でない双方向ストリームを、要求として受け口へ渡す。
///
/// `frame_type` は信号値の判定で読んでしまった最初の可変長整数。
///
/// **判定するのは要求を待っている側だけ。** サーバは要求を待つので、そこに
/// 載ってはならないフレーム型が来たら接続エラー ([`FRAMES_FORBIDDEN_ON_REQUEST`])。
/// クライアントは要求を待たない — HTTP/3 でサーバが開いてよい双方向ストリームは
/// WebTransport のものだけ (draft-ietf-webtrans-http3-16 §4.2) なので、それ以外は
/// このストリームだけ手放す。役割で判定が変わるのはここだけなので、受け口の
/// 有無で分ける。
///
/// **HEADERS より前の知らないフレームは読み飛ばす** (RFC 9114 §9)。先頭が GREASE
/// だというだけで要求を落とすと、GREASE を送る相手のセッションが張れない。
/// 待つのは [`REQUEST_PREAMBLE_DEADLINE`] まで。過ぎたらこのストリームだけ
/// `H3_REQUEST_INCOMPLETE` で打ち切る。
async fn route_request(
    connection: &quinn::Connection,
    dispatcher: &Dispatcher,
    frame_type: u64,
    mut sender: quinn::SendStream,
    mut receiver: quinn::RecvStream,
) {
    if !dispatcher.accepts_requests() {
        return;
    }
    let skipped =
        tokio::time::timeout(REQUEST_PREAMBLE_DEADLINE, skip_to_headers(&mut receiver, frame_type))
            .await;
    match skipped {
        Ok(Ok(())) => dispatcher.deliver_request(sender, receiver),
        Ok(Err(Error::Http3(code))) => close_connection(connection, code),
        // 読み終わる前にストリームが終わった。このストリームだけの話。
        Ok(Err(_)) => {}
        Err(_) => {
            let code = quinn::VarInt::from_u64(Http3ErrorCode::RequestIncomplete.to_u64())
                .unwrap_or(quinn::VarInt::from_u32(0));
            let _ = sender.reset(code);
            let _ = receiver.stop(code);
        }
    }
}

/// 要求ストリームの先頭フレーム型を検査する。
///
/// 畳むべきなら符号を返す。判定を関数に分けているのは、接続がなくても試験できる
/// 形にしておくため ([`inspect_control_frame`] と同じ理由)。
///
/// 符号はどれも `H3_FRAME_UNEXPECTED`。RFC 9114 は「そのストリームで受け取っては
/// ならないフレーム」をこの符号で括っている (§4.1、§7.2.3〜§7.2.8)。
pub(crate) fn inspect_request_frame(frame_type: u64) -> core::result::Result<(), Http3ErrorCode> {
    let forbidden = RESERVED_FRAME_TYPES.contains(&frame_type)
        || FRAMES_FORBIDDEN_ON_REQUEST.contains(&frame_type);
    if forbidden {
        return Err(Http3ErrorCode::FrameUnexpected);
    }
    Ok(())
}

/// 見出しのセッション ID を読む。
async fn read_session_id(receiver: &mut quinn::RecvStream) -> Option<SessionId> {
    let raw = read_var_int(receiver).await.ok()?;
    let stream_id = crate::domain::values::stream_ids::StreamId::try_from_u64(raw).ok()?;
    SessionId::try_from_stream_id(stream_id).ok()
}

/// 相手の制御ストリームを読み続ける。SETTINGS の後は GOAWAY だけを見る。
///
/// **違反は接続ごと畳む。** ここで起きることは接続エラーで、このストリーム 1 本の
/// 問題ではない (RFC 9114 §8.1)。読み飛ばすと、仕様が「接続を落とせ」と定める形を
/// 黙って通す。接続の複製を握るので、[`crate::presentation::connections`] の
/// `ConnectionState::drop` が明示的に閉じるまでこのタスクは残る。
async fn drain_control_stream(
    connection: quinn::Connection,
    dispatcher: Dispatcher,
    mut receiver: quinn::RecvStream,
) {
    let code = loop {
        if let Err(code) = read_control_frame(&dispatcher, &mut receiver).await {
            break code;
        }
    };
    close_connection(&connection, code);
}

/// GOAWAY のペイロードの上限。可変長整数 1 つなので 8 バイトで足りる。
///
/// 超えるものは同 §7.1 の `H3_FRAME_ERROR`。
const GOAWAY_PAYLOAD_LIMIT: usize = 8;

/// 制御ストリームのフレームを 1 つ読み、検査する。畳むべきなら符号を返す。
///
/// **解釈しない型は長さを問わず読み捨てる。** 中身を溜めるのは GOAWAY だけで、
/// ほかは型だけで判定が済む。全部を上限つきで溜める形だと、RFC 9114 §9 が
/// 無視を求める知らない型 (GREASE) の大きなフレーム 1 つで、何も違反していない
/// 接続を `H3_FRAME_ERROR` で落とすことになる。読み捨てるだけなら確保は一定。
async fn read_control_frame(
    dispatcher: &Dispatcher,
    receiver: &mut quinn::RecvStream,
) -> core::result::Result<(), Http3ErrorCode> {
    let frame_type = read_var_int(receiver).await.map_err(|error| to_control_stream_error(&error))?;
    if RESERVED_FRAME_TYPES.contains(&frame_type) {
        // HTTP/2 の遺物 (同 §7.2.8)。
        return Err(Http3ErrorCode::FrameUnexpected);
    }
    if frame_type == frame_types::GOAWAY {
        let payload = read_frame_body_within(receiver, GOAWAY_PAYLOAD_LIMIT)
            .await
            .map_err(|error| to_control_stream_error(&error))?;
        return inspect_control_frame(dispatcher, frame_type, &payload);
    }
    inspect_control_frame(dispatcher, frame_type, &[])?;
    let length = read_var_int(receiver).await.map_err(|error| to_control_stream_error(&error))?;
    discard_raw(receiver, length).await.map_err(|error| to_control_stream_error(&error))
}

/// 制御ストリームが読めなくなった理由を接続エラーの符号へ写す。
///
/// **読み取り失敗を黙って抜けない。** 抜けると、以後この接続の GOAWAY を誰も
/// 見なくなるうえ、仕様が接続エラーと定める形をそのまま通す。理由は 3 つに分かれる。
///
/// - **仕様違反として読めなかった。** [`read_frame`] は予約フレーム型を
///   `H3_FRAME_UNEXPECTED` で弾く (RFC 9114 §7.2.8)。判定はあちらに集めてあるので、
///   ここでは符号を写すだけ。読み飛ばすと、PING (0x06) を 1 本書くだけで判定を
///   素通りできる。
/// - **フレームが壊れていた。** 長さが上限を超える、途中で切れる、可変長整数が
///   値域外 — いずれも同 §7.1 が `H3_FRAME_ERROR` と定める。
/// - **ストリームか接続が終わった。** 「制御ストリームが閉じられたら
///   `H3_CLOSED_CRITICAL_STREAM` の接続エラーとして扱わなければならない」
///   (同 §6.2.1)。接続そのものが終わっていた場合は [`close_connection`] が
///   何もしないので、この符号が外へ出るのは相手が本当に閉じたときだけ。
const fn to_control_stream_error(error: &Error) -> Http3ErrorCode {
    match error {
        Error::Http3(code) => *code,
        Error::Codec(_) => Http3ErrorCode::FrameError,
        _ => Http3ErrorCode::ClosedCriticalStream,
    }
}

/// 制御ストリームのフレーム 1 つを検査し、必要なら記録する。
///
/// 畳むべきなら符号を返す。判定を関数に分けているのは、接続がなくても試験できる
/// 形にしておくため。
fn inspect_control_frame(
    dispatcher: &Dispatcher,
    frame_type: u64,
    payload: &[u8],
) -> core::result::Result<(), Http3ErrorCode> {
    if FRAMES_FORBIDDEN_ON_CONTROL.contains(&frame_type) {
        return Err(Http3ErrorCode::FrameUnexpected);
    }
    if frame_type == frame_types::SETTINGS {
        // 「2 つ目の SETTINGS を制御ストリームで受け取ったら
        // `H3_FRAME_UNEXPECTED` の接続エラー」(RFC 9114 §7.2.4)。1 つ目は
        // 確立時に読み終えているので、ここへ来るものは必ず 2 つ目。
        return Err(Http3ErrorCode::FrameUnexpected);
    }
    if frame_type != frame_types::GOAWAY {
        // 知らない型は無視してよい (同 §9)。CANCEL_PUSH と MAX_PUSH_ID は
        // 制御ストリームに載ってよい型で、プッシュを扱わないので解釈しない。
        return Ok(());
    }
    let Ok(identifier) = read_goaway_identifier(payload) else {
        // ペイロードが可変長整数 1 つでない。同 §7.1 が `H3_FRAME_ERROR` と定める。
        return Err(Http3ErrorCode::FrameError);
    };
    dispatcher.record_goaway(identifier)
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
///
/// **終わったら接続エラー。** QPACK のエンコーダ／デコーダストリームも重要
/// ストリームで、「送り手はどちらのストリームも閉じてはならず、閉じられたことは
/// `H3_CLOSED_CRITICAL_STREAM` の接続エラーとして扱わなければならない」
/// (RFC 9204 §4.2)。制御ストリームと同じ扱いにする。接続そのものが終わっていた
/// 場合は [`close_connection`] が何もしない。
async fn drain_quietly(connection: &quinn::Connection, mut receiver: quinn::RecvStream) {
    let mut scratch = [0u8; 256];
    while receiver.read(&mut scratch).await.map(|read| read.is_some()).unwrap_or(false) {}
    close_connection(connection, Http3ErrorCode::ClosedCriticalStream);
}

/// 相手の QPACK エンコーダストリームを見張る。容量 0 の設定以外が届いたら接続エラー。
///
/// 動的テーブルの容量は 0 で通知している (`QPACK_MAX_TABLE_CAPACITY`)。接続エラーに
/// するのは、RFC 9204 §4.3.1 の "The decoder MUST treat a new dynamic table capacity
/// value that exceeds this limit as a connection error of type
/// QPACK_ENCODER_STREAM_ERROR" と、容量 0 の表への挿入・複製 (どれも収まらない)。
///
/// **容量 0 の設定 (`0x20`) は通す。** §3.2.3 は容量 0 の相手へは命令を送るなと
/// 求めるが、受け手を接続エラーにする規定は §4.3.1 の「上限を超える」だけで、0 は
/// 超えない。実測した Chromium 156 は接続のたびに `0x20` を 1 バイト送ってくる。
/// 弾くとブラウザの拡張 CONNECT がすべて失敗する。値 0 は 5 ビット前置整数で
/// 1 バイトにしか表せないので、`0x20` だけを見ればよい。
///
/// **型だけ書いて開いておくのも正当。** その場合は終わるまで待ち、終わったら
/// [`drain_quietly`] と同じく `H3_CLOSED_CRITICAL_STREAM`。
async fn refuse_encoder_instructions(
    connection: &quinn::Connection,
    mut receiver: quinn::RecvStream,
) {
    let mut scratch = [0u8; 64];
    let code = loop {
        match receiver.read(&mut scratch).await {
            Ok(Some(read)) if scratch[..read].iter().all(|byte| *byte == SET_ZERO_CAPACITY) => {}
            Ok(Some(_)) => break Http3ErrorCode::QpackEncoderStreamError,
            _ => break Http3ErrorCode::ClosedCriticalStream,
        }
    };
    close_connection(connection, code);
}

/// 動的テーブルの容量を 0 にする命令 (Set Dynamic Table Capacity、RFC 9204 §4.3.1)。
const SET_ZERO_CAPACITY: u8 = 0b0010_0000;

/// 知らない型のストリームの読み取りを中止する (RFC 9114 §6.2)。
fn abort_reading(mut receiver: quinn::RecvStream) {
    let code = u32::try_from(Http3ErrorCode::StreamCreationError.to_u64()).unwrap_or(0);
    let _ = receiver.stop(code.into());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::errors::CodecError;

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

        assert_eq!(first.datagrams.recv().await.expect("delivered").into_payload(), b"a");
        assert_eq!(second.datagrams.recv().await.expect("delivered").into_payload(), b"b");
    }

    #[tokio::test]
    async fn drops_a_datagram_for_an_unregistered_session() {
        let dispatcher = Dispatcher::new();
        let mut inbox = dispatcher.register(make_session_id(0));
        route_datagram(&dispatcher, &[0x09, b'x']);
        route_datagram(&dispatcher, &[0x00, b'y']);

        // 未登録宛は捨てられ、自分宛だけが届く。
        assert_eq!(inbox.datagrams.recv().await.expect("delivered").into_payload(), b"y");
    }

    /// クォータ ID 0 宛で、中身が `len` バイトのデータグラム。
    fn make_datagram(len: usize) -> Vec<u8> {
        let mut payload = vec![0u8; len + 1];
        payload[0] = 0x00;
        payload
    }

    #[tokio::test]
    async fn drops_datagrams_beyond_the_connection_byte_budget() {
        let dispatcher = Dispatcher::new();
        let mut first = dispatcher.register(make_session_id(0));
        let _second = dispatcher.register(make_session_id(1));
        let half = MAX_QUEUED_DATAGRAM_BYTES / 2;

        route_datagram(&dispatcher, &make_datagram(half));
        route_datagram(&dispatcher, &make_datagram(half));
        // 予算ちょうどで満ち、別のセッション宛でも 1 バイトも入らない。
        let mut other = make_datagram(1);
        other[0] = 0x01;
        route_datagram(&dispatcher, &other);
        assert_eq!(dispatcher.datagram_bytes.load(Ordering::Acquire), MAX_QUEUED_DATAGRAM_BYTES);

        // 1 通読めば、そのぶんだけ戻って次が入る。
        let read = first.datagrams.recv().await.expect("delivered").into_payload();
        assert_eq!(read.len(), half);
        route_datagram(&dispatcher, &make_datagram(half));
        assert_eq!(dispatcher.datagram_bytes.load(Ordering::Acquire), MAX_QUEUED_DATAGRAM_BYTES);
        assert_eq!(first.datagrams.recv().await.expect("delivered").into_payload().len(), half);
        assert_eq!(first.datagrams.recv().await.expect("delivered").into_payload().len(), half);
        assert!(first.datagrams.try_recv().is_err(), "the third was dropped, not queued");
    }

    #[test]
    fn returns_the_budget_of_datagrams_left_unread_when_the_session_goes() {
        let dispatcher = Dispatcher::new();
        let inbox = dispatcher.register(make_session_id(0));
        route_datagram(&dispatcher, &make_datagram(1000));
        route_datagram(&dispatcher, &make_datagram(1000));
        assert_eq!(dispatcher.datagram_bytes.load(Ordering::Acquire), 2000);

        drop(inbox);
        assert_eq!(dispatcher.datagram_bytes.load(Ordering::Acquire), 0);
    }

    #[test]
    fn returns_the_budget_of_a_datagram_dropped_for_the_count_limit() {
        let dispatcher = Dispatcher::new();
        let _inbox = dispatcher.register(make_session_id(0));
        for _ in 0..=MAX_QUEUED_DATAGRAMS {
            route_datagram(&dispatcher, &make_datagram(10));
        }
        // 件数で溢れた 1 通は予算に残らない。
        assert_eq!(dispatcher.datagram_bytes.load(Ordering::Acquire), MAX_QUEUED_DATAGRAMS * 10);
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
        dispatcher.record_goaway(12).expect("the first identifier is always allowed");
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
            let overflow = push_bounded(&mut queue, value, MAX_PENDING_STREAMS);
            // 溢れたものは呼び出し側へ返す。黙って落とすと符号つきで閉じられない
            // (draft-ietf-webtrans-http3-16 §4.6)。
            assert_eq!(overflow.is_some(), value >= MAX_PENDING_STREAMS);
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
        // RFC 9114 §5.2 は「以前に受け取ったものより大きい識別子を含む GOAWAY の
        // 受信は `H3_ID_ERROR` の接続エラーとして扱わなければならない」と定める。
        // 黙って捨てるだけでは、一度「開くな」と言われた範囲を緩めようとする相手と
        // 通信を続けることになる。
        let dispatcher = Dispatcher::new();
        dispatcher.record_goaway(8).expect("the first identifier is always allowed");
        assert_eq!(dispatcher.peek_goaway(), Some(8));

        dispatcher.record_goaway(4).expect("narrowing is allowed");
        assert_eq!(dispatcher.peek_goaway(), Some(4));

        assert_eq!(dispatcher.record_goaway(64), Err(Http3ErrorCode::IdError));
        assert_eq!(dispatcher.peek_goaway(), Some(4), "the recorded value must not move");
    }

    #[test]
    fn refuses_the_frames_a_control_stream_must_not_carry() {
        // RFC 9114 §7.2.1 (DATA)、§7.2.2 (HEADERS)、§7.2.5 (PUSH_PROMISE)。
        // 要求ストリーム用のフレームを制御ストリームへ流す相手は、読み飛ばさず
        // 接続ごと落とす。
        let dispatcher = Dispatcher::new();
        for forbidden in FRAMES_FORBIDDEN_ON_CONTROL {
            assert_eq!(
                inspect_control_frame(&dispatcher, forbidden, &[]),
                Err(Http3ErrorCode::FrameUnexpected),
                "{forbidden:#x} must close the connection"
            );
        }
        // 2 つ目の SETTINGS (§7.2.4)。1 つ目は確立時に読み終えている。
        assert_eq!(
            inspect_control_frame(&dispatcher, frame_types::SETTINGS, &[]),
            Err(Http3ErrorCode::FrameUnexpected)
        );
        // 知らない型は無視してよい (§9)。弾きすぎると GREASE で落ちる。
        assert_eq!(inspect_control_frame(&dispatcher, 0x21, b"greased"), Ok(()));
    }

    #[test]
    fn names_the_frames_http3_forbids_on_a_control_stream() {
        // DATA, HEADERS, PUSH_PROMISE。値を取り違えると、制御ストリームに載って
        // よいものまで巻き込む。
        assert_eq!(
            FRAMES_FORBIDDEN_ON_CONTROL,
            [frame_types::DATA, frame_types::HEADERS, frame_types::PUSH_PROMISE, 0x41]
        );
        for allowed in [frame_types::CANCEL_PUSH, frame_types::GOAWAY, frame_types::MAX_PUSH_ID] {
            assert!(
                !FRAMES_FORBIDDEN_ON_CONTROL.contains(&allowed),
                "{allowed:#x} may appear on a control stream"
            );
        }
    }

    #[test]
    fn refuses_a_goaway_whose_payload_is_not_one_var_int() {
        // フレームのペイロードが規定のフィールドで終わらない・余分がある場合は
        // `H3_FRAME_ERROR` (RFC 9114 §7.1)。黙って読み飛ばすと、壊れた GOAWAY を
        // 送るだけで判定を素通りできる。
        let dispatcher = Dispatcher::new();
        for broken in [&[0x0c, 0x00][..], &[][..]] {
            assert_eq!(
                inspect_control_frame(&dispatcher, frame_types::GOAWAY, broken),
                Err(Http3ErrorCode::FrameError),
                "{broken:?} must close the connection"
            );
        }
    }

    #[test]
    fn records_a_goaway_that_arrives_on_the_control_stream() {
        // 正当な GOAWAY はここを通って記録される。上の「弾く」試験が理由の違う
        // ところで通っていないことを確かめる。
        let dispatcher = Dispatcher::new();
        assert_eq!(inspect_control_frame(&dispatcher, frame_types::GOAWAY, &[0x0c]), Ok(()));
        assert_eq!(dispatcher.peek_goaway(), Some(12));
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
    fn refuses_the_frames_a_request_stream_must_not_carry() {
        // 要求ストリームの型は `read_frame` を通らない。双方向ストリームの
        // 振り分けが信号値の判定で先頭の可変長整数を自分で読むので、あちらに
        // 置いた `RESERVED_FRAME_TYPES` の判定がここだけ効かない。
        for forbidden in FRAMES_FORBIDDEN_ON_REQUEST {
            assert_eq!(
                inspect_request_frame(forbidden),
                Err(Http3ErrorCode::FrameUnexpected),
                "{forbidden:#x} must close the connection"
            );
        }
        // HTTP/2 の遺物も同じ符号で閉じる (RFC 9114 §7.2.8)。
        for reserved in RESERVED_FRAME_TYPES {
            assert_eq!(
                inspect_request_frame(reserved),
                Err(Http3ErrorCode::FrameUnexpected),
                "{reserved:#x} must close the connection"
            );
        }
        // 始端以外の WT_STREAM (draft-ietf-webtrans-http3-17 §4.3)。
        assert_eq!(inspect_request_frame(0x41), Err(Http3ErrorCode::FrameUnexpected));
        // 拡張 CONNECT はここを通る。弾いたらセッションが 1 本も張れない。
        assert_eq!(inspect_request_frame(frame_types::HEADERS), Ok(()));
        // 知らない型は無視してよい (同 §9)。弾きすぎると GREASE を送る相手で落ちる。
        assert_eq!(inspect_request_frame(0x21), Ok(()));
    }

    #[test]
    fn names_the_frames_http3_forbids_on_a_request_stream() {
        // 値を取り違えると、要求ストリームに載ってよい HEADERS まで巻き込む。
        assert!(
            !FRAMES_FORBIDDEN_ON_REQUEST.contains(&frame_types::HEADERS),
            "a request stream begins with HEADERS"
        );
        // 制御ストリーム側の表と裏返しの関係にあること。HEADERS だけが入れ替わり、
        // DATA と PUSH_PROMISE はどちらでも禁止。
        for control_only in [
            frame_types::CANCEL_PUSH,
            frame_types::SETTINGS,
            frame_types::GOAWAY,
            frame_types::MAX_PUSH_ID,
        ] {
            assert!(
                FRAMES_FORBIDDEN_ON_REQUEST.contains(&control_only),
                "{control_only:#x} only belongs on the control stream"
            );
            assert!(!FRAMES_FORBIDDEN_ON_CONTROL.contains(&control_only));
        }
    }

    #[test]
    fn keeps_a_queue_below_the_limit_intact() {
        let mut queue = Vec::new();
        assert_eq!(push_bounded(&mut queue, 1, 4), None);
        assert_eq!(push_bounded(&mut queue, 2, 4), None);
        assert_eq!(queue, vec![1, 2]);
    }

    #[test]
    fn names_the_web_transport_codes_as_iana_registers_them() {
        // draft-ietf-webtrans-http3-16 §9.5。応用の範囲 (0x52e4a40fa8db 〜) へは
        // 写さない。写すと相手には応用のリセットとして届く。
        assert_eq!(WT_BUFFERED_STREAM_REJECTED, 0x3994_bd84);
        assert_eq!(WT_SESSION_GONE, 0x170d_7b68);
    }

    #[test]
    fn remembers_a_session_once_it_is_unregistered() {
        // 終わったセッション宛に後から届くストリームを保留に積まないための記録。
        // 登録していない (拒否した) セッションにも効くこと。
        let dispatcher = Dispatcher::new();
        let _inbox = dispatcher.register(make_session_id(0));
        dispatcher.unregister(make_session_id(0));
        dispatcher.unregister(make_session_id(1));
        dispatcher.unregister(make_session_id(1));

        let routes = dispatcher.routes.lock().expect("not poisoned");
        assert_eq!(routes.retired, [make_session_id(0), make_session_id(1)]);
    }

    #[test]
    fn forgets_the_oldest_retired_session_beyond_the_cap() {
        // 終わったセッションは接続が続くかぎり溜まる。上限が無いと、開いて閉じる
        // だけでこちらのメモリを伸ばせる。
        let dispatcher = Dispatcher::new();
        let count = u64::try_from(MAX_RETIRED_SESSIONS).expect("fits") + 2;
        for quarter in 0..count {
            dispatcher.unregister(make_session_id(quarter));
        }
        let routes = dispatcher.routes.lock().expect("not poisoned");
        assert_eq!(routes.retired.len(), MAX_RETIRED_SESSIONS);
        assert_eq!(routes.retired.front(), Some(&make_session_id(2)));
        assert_eq!(routes.retired.back(), Some(&make_session_id(count - 1)));
    }

    #[test]
    fn closes_the_connection_when_the_control_stream_ends() {
        // RFC 9114 §6.2.1。読み取り失敗を黙って抜けると、以後この接続の GOAWAY を
        // 誰も見なくなるうえ、仕様が接続エラーと定める形をそのまま通す。
        for ended in [
            Error::ReadExact(quinn::ReadExactError::FinishedEarly(0)),
            Error::Connection(quinn::ConnectionError::LocallyClosed),
            Error::Closed,
        ] {
            assert_eq!(
                to_control_stream_error(&ended),
                Http3ErrorCode::ClosedCriticalStream,
                "{ended:?} must be a closed critical stream"
            );
        }
    }

    #[test]
    fn keeps_the_code_a_forbidden_control_frame_already_carries() {
        // 予約フレーム型の判定は `read_frame` にある。制御ストリームの読み手が
        // 失敗を捨てると、PING (0x06) を 1 本書くだけでその判定を素通りできる。
        assert_eq!(
            to_control_stream_error(&Error::Http3(Http3ErrorCode::FrameUnexpected)),
            Http3ErrorCode::FrameUnexpected
        );
        // 壊れたフレームは `H3_FRAME_ERROR` (同 §7.1)。
        for broken in [CodecError::MalformedField, CodecError::UnexpectedEnd] {
            assert_eq!(
                to_control_stream_error(&Error::Codec(broken)),
                Http3ErrorCode::FrameError,
                "{broken:?} must be a frame error"
            );
        }
    }

    #[test]
    fn names_the_stream_type_reserved_for_server_push() {
        // プッシュストリームはどちらの役でも違反。サーバは受け取ってはならず
        // (RFC 9114 §6.2.2)、クライアントも `MAX_PUSH_ID` を送らないので
        // 許した数は 0 (同 §4.6)。値を取り違えると制御ストリーム (0x00) や
        // QPACK (0x02、0x03) まで巻き込む。
        assert_eq!(stream_types::PUSH, 0x01);
        for handled in [
            stream_types::CONTROL,
            stream_types::QPACK_ENCODER,
            stream_types::QPACK_DECODER,
            stream_types::WEBTRANSPORT_UNIDIRECTIONAL,
        ] {
            assert_ne!(handled, stream_types::PUSH, "{handled:#x} is not a push stream");
        }
    }
}
