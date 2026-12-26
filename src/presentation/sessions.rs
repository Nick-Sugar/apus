//! WebTransport セッションの公開 API。
//!
//! W3C WebTransport の `WebTransport` インタフェースに対応する。
//!
//! 受信は接続側の振り分けを通る。セッションが直接 quinn を読むと、同じ接続に
//! 載っている他のセッション宛のものを取りこぼす
//! ([`crate::infrastructure::http3::dispatchers`])。
//!
//! # CONNECT ストリーム
//!
//! セッションは拡張 CONNECT を運んだ双方向ストリームに紐づく。そのストリームが
//! 閉じるとセッションも終わる (draft-ietf-webtrans-http3-16 §6)。終了カプセルもここへ書く。
//! 使わなくても開いたまま抱えるのはそのため。
//!
//! # セッション単位のフロー制御 (draft-ietf-webtrans-http3-16 §5)
//!
//! 上限を広げるカプセル (`WT_MAX_DATA`・`WT_MAX_STREAMS`) も CONNECT ストリームへ
//! 書く。書くのは見張り役だけで、読み手や手放したストリームは「広げる時期が来た」と
//! 起こすだけ。こうすると、値の決定と書き込みが 1 か所で直列になり、ワイヤ上の値が
//! 必ず増える — 増えない更新を受けた相手はセッションを閉じる (§5.6.2、§5.6.4)。
//! 手放したストリームの `Drop` からも起こせる (`Drop` では書けない)。
//!
//! 違反を見つけたら CONNECT ストリームを `WT_FLOW_CONTROL_ERROR` でリセットする。
//! 応用の符号ではないので終了カプセルには載せない (`WT_ALPN_ERROR` と同じ扱い)。
//!
//! フロー制御が無効なら (ブラウザ相手がそう) 何も数えず、相手のフロー制御
//! カプセルも無視する (§5.1 の MUST)。

use crate::application::use_cases::open_sessions::LOCAL_FLOW_LIMITS;
use crate::application::use_cases::send_datagrams::{measure_capacity, write_datagram_payload};
use crate::domain::entities::flow_controls::{FlowControl, FlowUpdate};
use crate::domain::entities::sessions::{CloseInfo, Session as SessionEntity, SessionState};
use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::domain::values::session_ids::SessionId;
use crate::domain::values::stream_ids::StreamDirection;
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::capsules::{
    Capsule, CloseSession, FLOW_CONTROL_CAPSULE_TYPES, PROHIBITED_CAPSULE_TYPES, capsule_types,
    decode_close_session, decode_flow_control_value, encode_capsule,
};
use crate::infrastructure::transports::DEFAULT_STREAM_RECEIVE_WINDOW;
use crate::infrastructure::http3::dispatchers::close_connection;
use crate::infrastructure::http3::readers::DataStreamReader;
use crate::infrastructure::http3::writers::write_all_within_deadline;
use crate::infrastructure::codecs::http3_frames::{
    Http3Frame, encode_http3_frame, encode_web_transport_stream_header,
    encode_web_transport_unidirectional_header,
};
use crate::infrastructure::http3::dispatchers::{
    BidirectionalStream, QueuedDatagram, SessionInboxReader,
};
use crate::presentation::connections::WebTransportConnection;
use crate::presentation::streams::{RecvStream, SendStream, session_gone, wait_session_end};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tokio::task::JoinHandle;

/// セッションを開くときの設定。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionConfig<'a> {
    /// 接続先。`:authority` と SNI と証明書の名前照合に使う。
    pub authority: &'a str,
    /// 接続先のパス。`:path` になる。
    pub path: &'a str,
    /// `origin` ヘッダ。ブラウザ以外のクライアントでは [`None`] でよい。
    pub origin: Option<&'a str>,
    /// 提示するアプリケーションプロトコル。優先順。空なら提示しない
    /// ([`WebTransportConnection::open_session_with_protocols`])。
    pub protocols: &'a [&'a str],
    /// 同時に開く WebTransport セッション数の上限として相手に伝える値。
    pub max_sessions: u64,
}

impl<'a> SessionConfig<'a> {
    /// 接続先だけを指定して既定値で組み立てる。
    pub const fn new(authority: &'a str, path: &'a str) -> Self {
        Self { authority, path, origin: None, protocols: &[], max_sessions: 1 }
    }

    /// `origin` ヘッダを設定する。
    pub const fn with_origin(mut self, origin: &'a str) -> Self {
        self.origin = Some(origin);
        self
    }

    /// 提示するアプリケーションプロトコルを優先順で設定する
    /// (draft-ietf-webtrans-http3-16 §3.3)。
    ///
    /// サーバがこの中から選ばなければセッションは開かない。選ばれたものは
    /// [`Session::peek_protocol`] で読める。
    pub const fn with_protocols(mut self, protocols: &'a [&'a str]) -> Self {
        self.protocols = protocols;
        self
    }

    /// 同時セッション数の上限を設定する。
    pub const fn with_max_sessions(mut self, max_sessions: u64) -> Self {
        self.max_sessions = max_sessions;
        self
    }

    /// SNI と証明書照合に使うホスト名を返す。
    ///
    /// `:authority` はポートを含みうるので、そこは落とす。
    pub fn to_server_name(&self) -> &'a str {
        match self.authority.rsplit_once(':') {
            // IPv6 リテラルのコロンと取り違えないよう、後ろが数字のときだけ落とす。
            // 空も弾く。`"example.com:"` は末尾のコロンごと落ちてしまい、
            // `sample/server/src/main.rs` の `strip_port` と判定が食い違う。
            Some((host, port))
                if !port.is_empty() && port.chars().all(|digit| digit.is_ascii_digit()) =>
            {
                host
            }
            _ => self.authority,
        }
    }
}

/// 確立した WebTransport セッション。
///
/// # すべての操作が `&self`
///
/// 実際の使い方はセッションを [`std::sync::Arc`] に入れ、データグラムとストリームを
/// 別のタスクで並行に扱う形になる。そこから `&mut self` の関数は呼べない。
/// 終了カプセルを送る口は [`Session::close`] しかないので、`&mut self` だと
/// **普通に書いた時点でセッションを畳めなくなる**。状態と送信口は内側で
/// 錠を持ち、外からは共有参照だけで足りるようにしてある。
///
/// # 受信の 3 経路は別々の錠
///
/// 1 つにまとめると、データグラムを待っている間ストリームを受け取れない。
/// 待ちながら錠を握り続けるため、片方が来るまでもう片方が進めない。
#[derive(Debug)]
pub struct Session {
    connection: WebTransportConnection,
    /// 不変。錠を取らずに読める。
    id: SessionId,
    /// 状態機械、フロー制御、CONNECT ストリームの送信側。見張り役と共有し、
    /// 配下のストリームは弱参照で持つ。
    core: Arc<SessionCore>,
    datagrams: AsyncMutex<DatagramInbox>,
    bidirectional: AsyncMutex<BidirectionalInbox>,
    unidirectional: AsyncMutex<UnidirectionalInbox>,
    /// 相手がセッションを閉じたら埋まる。
    closed: watch::Receiver<Option<CloseInfo>>,
    /// 相手が終了を予告したら立つ。
    draining: watch::Receiver<bool>,
    /// CONNECT ストリームの見張り。セッションを捨てるときに止める。
    watcher: JoinHandle<()>,
    /// 交渉で決まったアプリケーションプロトコル。不変。
    protocol: Option<String>,
}

/// セッションと、その見張り役・配下のストリームが共有する部分。
#[derive(Debug)]
pub(crate) struct SessionCore {
    /// 状態機械。
    state: Mutex<SessionEntity>,
    /// セッション単位のフロー制御の勘定。
    flow: Mutex<FlowControl>,
    /// CONNECT ストリームの送信側。終了カプセルとフロー制御のカプセルを書く先。
    connect_send: AsyncMutex<quinn::SendStream>,
    /// 相手が上限を広げたら、待っている送り手を全員起こす。
    credit: Notify,
    /// 見張り役を起こす。更新を書く時期が来たか、違反を見つけたとき。
    wake: Notify,
    /// 違反を見つけた。見張り役が CONNECT ストリームを畳む。
    aborted: AtomicBool,
    /// セッションが終わったら埋まる。配下のストリームが見る終わりの印。
    ///
    /// **相手からの終了 (`Session::closed`) と分けてある。** draft-ietf-webtrans-http3-17
    /// §6 は終了カプセルを「送った」時点でもセッションの終わりとし、配下の
    /// ストリームを `WT_SESSION_GONE` で畳むよう求める (MUST)。相手の FIN だけを
    /// 待つと、相手の応用がストリームを握ったまま触らない限りこちらの `read` が
    /// 返らない (#20)。`closed` を自分で埋めると `wait_closed` が自分の終了情報を
    /// 返してしまうので、印を別に持つ。
    ended: watch::Sender<Option<CloseInfo>>,
}

/// 読み切らずに手放したストリームについて、相手が送っていたかもしれない量の上限。
///
/// shortcut: リセットされたストリームの最終サイズは相手の勘定に入る (§5.4) が、
/// quinn は公開しない。QUIC の 1 本あたりの受信窓を超えて先へ送られることはない
/// ので、既定の窓で上から見積もって戻す。応用が窓を広げた transport を渡すと
/// 見積もりが足りず、読まずに手放すたびに相手の窓が少しずつ減る。そういう応用が
/// 出たら、窓の値をセッションまで持ち回る。
const UNREAD_BOUND: u64 = DEFAULT_STREAM_RECEIVE_WINDOW as u64;

impl SessionCore {
    /// 状態機械の錠を取る。
    ///
    /// 錠が毒されるのは、握ったまま panic したときだけ。守っている区間は代入と
    /// 判定しかなく panic しないので、中身をそのまま使う。
    fn lock_state(&self) -> MutexGuard<'_, SessionEntity> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// フロー制御の錠を取る。毒されたときの扱いは [`SessionCore::lock_state`] と同じ。
    fn lock_flow(&self) -> MutexGuard<'_, FlowControl> {
        self.flow.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 通信できる状態かを判定する。
    fn is_ready(&self) -> bool {
        self.lock_state().to_state().allows_traffic()
    }

    /// 相手が上限を広げるのを待つ未来を作る。枠を確かめる**前に**作ること。
    pub(crate) fn wait_for_credit(&self) -> tokio::sync::futures::Notified<'_> {
        self.credit.notified()
    }

    /// 本体を最大 `wanted` バイト送る枠を取る。0 なら待つこと。
    pub(crate) fn reserve_data(&self, wanted: usize) -> usize {
        let granted = self.lock_flow().reserve_data(wanted as u64);
        // `wanted` 以下しか返らないので usize に収まる。
        usize::try_from(granted).unwrap_or(wanted)
    }

    /// 本体を `len` バイト読んだことを記録する。上限を超えていればセッションを畳む。
    pub(crate) fn record_received(&self, len: usize) -> Result<()> {
        let outcome = {
            let mut flow = self.lock_flow();
            flow.record_received(len as u64).map(|()| flow.has_update_due())
        };
        match outcome {
            Ok(due) => {
                self.wake_if(due);
                Ok(())
            }
            Err(error) => {
                self.request_abort();
                Err(error)
            }
        }
    }

    /// 相手が開いたストリームを 1 本受け取ったことを記録する。本数を超えていれば畳む。
    fn record_stream_accepted(&self, direction: StreamDirection) -> Result<()> {
        let outcome = self.lock_flow().record_stream_accepted(direction);
        if outcome.is_err() {
            self.request_abort();
        }
        outcome
    }

    /// 手放したストリームの枠を戻す。
    ///
    /// `opened_by_peer` は相手が開いたものの方向 (本数の枠を戻す)。`unread` は終端まで
    /// 読まずに手放したか (窓を [`UNREAD_BOUND`] だけ戻す)。
    pub(crate) fn release_stream(&self, opened_by_peer: Option<StreamDirection>, unread: bool) {
        let due = {
            let mut flow = self.lock_flow();
            if let Some(direction) = opened_by_peer {
                flow.record_stream_closed(direction);
            }
            if unread {
                flow.release_unread(UNREAD_BOUND);
            }
            flow.has_update_due()
        };
        self.wake_if(due);
    }

    /// 送るべき更新を 1 つ取り出す。錠は返す前に放す。
    fn take_flow_update(&self) -> Option<FlowUpdate> {
        self.lock_flow().take_update()
    }

    /// 更新を書く時期なら見張り役を起こす。
    fn wake_if(&self, due: bool) {
        if due {
            self.wake.notify_one();
        }
    }

    /// セッションの終わりを配下のストリームへ知らせる。2 度目以降は何もしない。
    fn record_ended(&self, info: CloseInfo) {
        self.ended.send_if_modified(|slot| {
            let first = slot.is_none();
            if first {
                *slot = Some(info);
            }
            first
        });
    }

    /// 違反を見つけた。見張り役に畳ませる。
    fn request_abort(&self) {
        self.aborted.store(true, Ordering::Relaxed);
        self.wake.notify_one();
    }
}

/// このセッション宛のデータグラムを待つ受け口。溢れたぶんは届かない。
type DatagramInbox = tokio::sync::mpsc::Receiver<QueuedDatagram>;

/// 相手が開いた双方向ストリームを待つ受け口。
type BidirectionalInbox = tokio::sync::mpsc::UnboundedReceiver<BidirectionalStream>;

/// 相手が開いた単方向ストリームを待つ受け口。
type UnidirectionalInbox = tokio::sync::mpsc::UnboundedReceiver<quinn::RecvStream>;

impl Session {
    /// 確立済みの部品からセッションを組み立てる。
    pub(crate) fn assemble(
        connection: WebTransportConnection,
        entity: SessionEntity,
        connect_send: quinn::SendStream,
        connect_recv: quinn::RecvStream,
        inbox: SessionInboxReader,
        protocol: Option<String>,
    ) -> Self {
        let id = entity.to_id();
        // 相手の初期値は接続の SETTINGS で決まり、接続上のすべてのセッションに
        // 掛かる (draft-ietf-webtrans-http3-16 §5.5)。
        let flow =
            FlowControl::negotiate(LOCAL_FLOW_LIMITS, connection.to_capabilities().flow_limits);
        let core = Arc::new(SessionCore {
            state: Mutex::new(entity),
            flow: Mutex::new(flow),
            connect_send: AsyncMutex::new(connect_send),
            credit: Notify::new(),
            wake: Notify::new(),
            aborted: AtomicBool::new(false),
            ended: watch::Sender::new(None),
        });
        let (sender, closed) = watch::channel(None);
        let (drain_sender, draining) = watch::channel(false);
        let watcher = tokio::spawn(watch_connect_stream(
            connect_recv,
            connection.clone(),
            id,
            Arc::clone(&core),
            sender,
            drain_sender,
        ));
        Self {
            connection,
            id,
            core,
            datagrams: AsyncMutex::new(inbox.datagrams),
            bidirectional: AsyncMutex::new(inbox.bidirectional),
            unidirectional: AsyncMutex::new(inbox.unidirectional),
            closed,
            draining,
            watcher,
            protocol,
        }
    }

    /// セッション ID を返す。CONNECT ストリームのストリーム ID と同じ。
    pub const fn to_id(&self) -> SessionId {
        self.id
    }

    /// 交渉で決まったアプリケーションプロトコルを返す
    /// (draft-ietf-webtrans-http3-16 §3.3)。
    ///
    /// 交渉していなければ [`None`]。クライアントでは提示した一覧からサーバが選んだ
    /// もの、サーバでは [`crate::IncomingSession::accept_with_protocol`] で選んだもの。
    pub fn peek_protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// 現在の状態を返す。
    ///
    /// 錠が毒されるのは、握ったまま panic したときだけ。守っている区間は代入と
    /// 判定しかなく panic しないので、起きたなら状態はもう信用できない。失敗と見る。
    pub fn to_state(&self) -> SessionState {
        self.core.state.lock().map_or(SessionState::Failed, |state| state.to_state())
    }

    /// 通信できる状態かを判定する。
    pub fn is_ready(&self) -> bool {
        self.to_state().allows_traffic()
    }

    /// データグラムを送れるかを判定する。
    pub fn accepts_datagrams(&self) -> bool {
        self.core.state.lock().is_ok_and(|state| state.accepts_datagrams())
    }

    /// このセッションが乗っている接続を返す。
    pub const fn peek_connection(&self) -> &WebTransportConnection {
        &self.connection
    }

    /// 相手のアドレスを返す。
    pub fn to_peer_address(&self) -> std::net::SocketAddr {
        self.connection.to_peer_address()
    }

    // --- データグラム ---

    /// 1 通のデータグラムに載せられる最大バイト数を返す。
    pub fn measure_datagram_capacity(&self) -> Option<usize> {
        let limit = self.connection.peek_quinn().max_datagram_size()?;
        measure_capacity(self.to_id(), limit as u64, 0).ok()
    }

    /// データグラムを送る。
    ///
    /// 順序も到達も保証しない。輻輳ウィンドウに入らない場合は捨てられる。
    pub fn send_datagram(&self, data: &[u8]) -> Result<()> {
        if !self.accepts_datagrams() {
            return Err(Error::Closed);
        }
        // 前置きだけを手元に書き、中身と合わせてちょうどの大きさで 1 度だけ確保する。
        // 中身ぶんを先にゼロで埋めてから写すと、送るたびに同じ量を 2 度なめる。
        let mut prefix = [0u8; 8];
        let prefix_len = write_datagram_payload(self.to_id(), &[], &mut prefix)?;
        let mut payload = Vec::with_capacity(prefix_len + data.len());
        payload.extend_from_slice(&prefix[..prefix_len]);
        payload.extend_from_slice(data);
        self.connection.peek_quinn().send_datagram(payload.into())?;
        Ok(())
    }

    /// このセッション宛のデータグラムを 1 通受け取る。
    ///
    /// 他のセッション宛は接続側で振り分けられるので、ここには来ない。
    pub async fn read_datagram(&self) -> Result<Vec<u8>> {
        let mut inbox = self.datagrams.lock().await;
        inbox.recv().await.map(QueuedDatagram::into_payload).ok_or(Error::Closed)
    }

    // --- ストリーム ---

    /// 双方向ストリームを開く。
    ///
    /// # 相手が枠を出すまで待つ
    ///
    /// **ここには期限を置いていない。** QUIC の同時ストリーム数は受け手が決めるので、
    /// 枠が尽きていれば空くまで待つ。これは背圧そのもので、ゆっくり畳む正当な相手を
    /// 期限で切ると、送れるはずのストリームが失敗する。
    /// [`crate::presentation::streams::SendStream::write_all`] と同じ扱い。
    ///
    /// 待ちの長さを相手に決めさせたくない応用は、[`tokio::time::timeout`] で
    /// 囲うこと。本クレートが期限を置くのは自分で決めた制御データだけで、
    /// セッションを開くところ (`WebTransportConnection::open_session`) はそちら。
    ///
    /// フロー制御が有効なら、先にセッションの本数の枠も待つ。相手が通知した本数より
    /// 多く開いてはならない (draft-ietf-webtrans-http3-16 §5.6.2 の MUST)。こちらも
    /// 背圧なので期限は置かない。
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream)> {
        self.verify_ready()?;
        self.wait_for_stream_credit(StreamDirection::Bidirectional).await?;
        let (mut send, receive) = self.connection.peek_quinn().open_bi().await?;
        self.write_stream_header(&mut send, StreamDirection::Bidirectional).await?;
        Ok((self.wrap_send(send), self.wrap_receive(receive, None)))
    }

    /// 単方向ストリームを開く。
    ///
    /// 枠が空くまで待つ点は [`Session::open_bi`] と同じ。
    pub async fn open_uni(&self) -> Result<SendStream> {
        self.verify_ready()?;
        self.wait_for_stream_credit(StreamDirection::Unidirectional).await?;
        let mut send = self.connection.peek_quinn().open_uni().await?;
        self.write_stream_header(&mut send, StreamDirection::Unidirectional).await?;
        Ok(self.wrap_send(send))
    }

    /// 単方向ストリームを 1 本開き、`payload` を書き切って終える。
    ///
    /// [`Session::open_uni`]、[`SendStream::write_all`]、[`SendStream::finish`] を
    /// 続けて呼ぶのと同じ。メッセージ 1 つをストリーム 1 本に載せる形 (FIN が区切りに
    /// なるので長さの前置が要らない) の近道。どれも背圧で待ちうるので、期限が要るなら
    /// 呼び出し側で `tokio::time::timeout` を掛けること。
    pub async fn send_uni(&self, payload: &[u8]) -> Result<()> {
        let mut send = self.open_uni().await?;
        send.write_all(payload).await?;
        send.finish()
    }

    /// セッションの本数の枠を 1 本取る。尽きていれば相手が広げるまで待つ。
    async fn wait_for_stream_credit(&self, direction: StreamDirection) -> Result<()> {
        let mut closed = self.core.ended.subscribe();
        loop {
            // 確かめる前に待ちを作る。後に作ると、確かめた直後に届いた更新を取り逃す。
            let widened = self.core.wait_for_credit();
            if self.core.lock_flow().reserve_stream(direction) {
                return Ok(());
            }
            tokio::select! {
                biased;
                () = wait_session_end(&mut closed) => return Err(Error::Closed),
                () = widened => {}
            }
        }
    }

    /// quinn の送信側を、このセッションのストリームとして包む。
    fn wrap_send(&self, send: quinn::SendStream) -> SendStream {
        SendStream::new(send, self.core.ended.subscribe(), Arc::downgrade(&self.core))
    }

    /// quinn の受信側を、このセッションのストリームとして包む。
    fn wrap_receive(
        &self,
        receive: quinn::RecvStream,
        opened_by_peer: Option<StreamDirection>,
    ) -> RecvStream {
        RecvStream::new(
            receive,
            self.core.ended.subscribe(),
            Arc::downgrade(&self.core),
            opened_by_peer,
        )
    }

    /// 見出し (信号値とセッション ID) を書く。
    async fn write_stream_header(
        &self,
        send: &mut quinn::SendStream,
        direction: StreamDirection,
    ) -> Result<()> {
        let mut buffer = [0u8; 16];
        let mut writer = Writer::new(&mut buffer);
        match direction {
            StreamDirection::Bidirectional => {
                encode_web_transport_stream_header(self.to_id(), &mut writer)?;
            }
            StreamDirection::Unidirectional => {
                encode_web_transport_unidirectional_header(self.to_id(), &mut writer)?;
            }
        }
        let written = writer.to_position();
        // 見出しは本クレートが決めた数バイトで、応用のデータではない。開けたての
        // ストリームの窓は相手が決めるので、開けない相手に無期限で付き合わない。
        write_all_within_deadline(send, &buffer[..written]).await?;
        Ok(())
    }

    /// 相手が開いた双方向ストリームを受け取る。
    ///
    /// 相手が通知した本数を超えて開いていたら、セッションを `WT_FLOW_CONTROL_ERROR`
    /// で畳む (draft-ietf-webtrans-http3-16 §5.6.2 の MUST)。
    ///
    /// shortcut: 数えるのは応用が受け取った時点。届いてから受け取るまでの超過は
    /// 見えないが、その間に握られる量は QUIC の同時ストリーム上限で頭打ちになる。
    /// 届いた時点で数えるには、振り分け役からセッションの勘定へ届く経路が要る。
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream)> {
        let mut inbox = self.bidirectional.lock().await;
        let (mut send, mut receive) = inbox.recv().await.ok_or(Error::Closed)?;
        if let Err(error) = self.core.record_stream_accepted(StreamDirection::Bidirectional) {
            let _ = send.reset(session_gone());
            let _ = receive.stop(session_gone());
            return Err(error);
        }
        Ok((
            self.wrap_send(send),
            self.wrap_receive(receive, Some(StreamDirection::Bidirectional)),
        ))
    }

    /// 相手が開いた単方向ストリームを受け取る。本数の扱いは [`Session::accept_bi`] と同じ。
    pub async fn accept_uni(&self) -> Result<RecvStream> {
        let mut inbox = self.unidirectional.lock().await;
        let mut receive = inbox.recv().await.ok_or(Error::Closed)?;
        if let Err(error) = self.core.record_stream_accepted(StreamDirection::Unidirectional) {
            let _ = receive.stop(session_gone());
            return Err(error);
        }
        Ok(self.wrap_receive(receive, Some(StreamDirection::Unidirectional)))
    }

    /// 通信できる状態かを確かめる。
    fn verify_ready(&self) -> Result<()> {
        if !self.is_ready() {
            return Err(Error::Closed);
        }
        Ok(())
    }

    // --- 終了 ---

    /// セッションを閉じる。
    ///
    /// CLOSE_WEBTRANSPORT_SESSION カプセルを CONNECT ストリームへ書いてから
    /// FIN を立てる (draft-ietf-webtrans-http3-16 §6)。QUIC 接続そのものは閉じないので、
    /// 同じ接続の他のセッションは生き続ける。
    ///
    /// 何度呼んでも、また同時に呼んでも、カプセルは 1 度しか出ない。
    pub async fn close(&self, code: u32, reason: &str) -> Result<()> {
        // **状態を進める前に確かめる。** 後で符号化に失敗すると、状態だけ
        // 「終了処理中」に進んでカプセルは出ない。2 度目の呼び出しは進んだ状態を
        // 見て `Ok` を返すので、呼び出し側には成功に見えて相手には何も届かない。
        verify_close_reason(reason)?;
        if !self.begin_closing(CloseInfo::new(code, reason))? {
            return Ok(());
        }
        if let Err(error) = self.write_close_capsule(code, reason).await {
            // 書けなかった。半端な状態で黙るより、終端まで進めて畳む。
            self.abandon();
            return Err(error);
        }
        self.core.lock_state().finish();
        // 送った時点でセッションは終わり (§6)。配下のストリームを畳ませる。
        self.core.record_ended(CloseInfo::new(code, reason));
        // 受信キューも畳む。閉じたセッションで待ち続ける読み手を残さない。
        // 相手から閉じられたときと同じ扱いにする。片方だけ畳むと、自分で
        // 閉じた側にだけタスクが残る。
        crate::presentation::connections::unregister_session(&self.connection, self.id);
        Ok(())
    }

    /// 終了カプセルを書けなかったセッションを終端へ倒す。
    ///
    /// 状態だけ「終了処理中」で止めると、`is_ready` は偽なのに待っている読み手は
    /// 起きないままになる。台帳からも外して畳み切る。
    fn abandon(&self) {
        self.core.lock_state().record_aborted();
        self.core.record_ended(CloseInfo::default());
        crate::presentation::connections::unregister_session(&self.connection, self.id);
    }

    /// 状態を「終了処理中」へ進める。既に進んでいれば [`false`]。
    ///
    /// 判定と遷移を 1 つの錠の中で済ませる。分けると、同時に呼ばれたときに
    /// 両方が通ってカプセルを 2 度書く。
    fn begin_closing(&self, info: CloseInfo) -> Result<bool> {
        let Ok(mut state) = self.core.state.lock() else {
            return Err(Error::Closed);
        };
        if state.to_state() != SessionState::Established {
            return Ok(false);
        }
        state.record_close_sent(info)?;
        Ok(true)
    }

    /// 終了カプセルを CONNECT ストリームへ書き、FIN を立てる。
    ///
    /// **書き込みには期限が要る。** 錠の内側なので、窓を開けない相手に止められると
    /// 以後この口を使う呼び出しがすべて止まる。加えて [`Session::close`] は状態を
    /// 先に進めてから来るので、止まったままだと 2 度目の `close` が成功を返しながら
    /// 相手には何も届かない。
    async fn write_close_capsule(&self, code: u32, reason: &str) -> Result<()> {
        let frame = frame_capsule(&Capsule::CloseSession(CloseSession { error_code: code, reason }))?;

        let mut send = self.core.connect_send.lock().await;
        write_capsule_or_reset(&mut send, &frame).await?;
        send.finish()?;
        Ok(())
    }

    /// このセッションだけを畳む予告を送る (draft-ietf-webtrans-http3-16 §4.7)。
    ///
    /// 効くのはこの 1 本だけで、同じ接続の他のセッションには何も起きない。
    /// 送っても受け取っても、同 §4.7 は「そのセッションを使い続けてよい。新しい
    /// WebTransport ストリームを開いてよいし、新しいデータグラムを送ってよい」と
    /// している。いずれも MAY で、続けることも止めることも許される。閉じるのは
    /// [`Session::close`]。
    ///
    /// **1 本だけ畳むならこちら。** 接続全体を畳む
    /// [`WebTransportConnection::send_goaway`] は他のセッションにも影響する。
    /// 加えて、GOAWAY の後に既存セッションを使い続けるかは相手の裁量 (MAY) で、
    /// 実測した Chromium 141 は使い続けずセッションを終了した。1 本だけ畳むつもりで
    /// GOAWAY を使うと、相手次第で結果が変わる。
    ///
    /// # 書き切れなければセッションは終わる
    ///
    /// 予告は数バイトだが、フロー制御の窓を開けない相手には書き切れない。その場合
    /// CONNECT ストリームはリセットされ、このセッションは終端 (`Failed`) へ進む。
    /// 途中まで書けたカプセルの尻に次のカプセルを継ぎ足さないための扱い。
    /// **エラーが返ったセッションは使い回さないこと。**
    ///
    /// [`WebTransportConnection::send_goaway`]:
    ///     crate::presentation::connections::WebTransportConnection::send_goaway
    pub async fn send_drain(&self) -> Result<()> {
        let frame = frame_capsule(&Capsule::DrainSession)?;

        let outcome = {
            let mut send = self.core.connect_send.lock().await;
            write_capsule_or_reset(&mut send, &frame).await
        };
        if outcome.is_err() {
            // 予告すら書き切れなかった。ストリームはリセット済みで、相手から見て
            // セッションは終わっている。手元の状態もそこへ合わせる — 合わせないと
            // `is_ready` が「まだ使える」と言い続け、待っている読み手も起きない。
            self.abandon();
        }
        outcome
    }

    /// 相手が終了を予告しているかを返す。
    ///
    /// 立っていても通信はできる。draft-ietf-webtrans-http3-16 §4.7 は予告の後も
    /// ストリームを開いてよい・データグラムを送ってよいとしている (MAY)。
    /// 新しいものを増やすのをやめ、手持ちを片付けてから閉じるのが行儀のよい応じ方。
    pub fn is_draining(&self) -> bool {
        *self.draining.borrow()
    }

    /// 相手が終了を予告するまで待つ。
    ///
    /// 既に予告されていれば待たずに返る。予告のないまま閉じられた場合は
    /// [`Error::Closed`]。
    pub async fn wait_draining(&self) -> Result<()> {
        let mut receiver = self.draining.clone();
        receiver.wait_for(|drained| *drained).await.map_err(|_| Error::Closed)?;
        Ok(())
    }

    /// 相手がセッションを閉じるまで待ち、終了情報を返す。
    ///
    /// 既に閉じていれば待たずに返る。CONNECT ストリームを読むのは内部の見張り役で、
    /// ここはその結果を受け取るだけ。読み手が 2 つあると取り合いになる。
    /// 状態機械への記録も見張り役が済ませるので、この関数を呼ばなくても
    /// [`Session::to_state`] は終了を映す。
    pub async fn wait_closed(&self) -> Result<CloseInfo> {
        let mut receiver = self.closed.clone();
        let slot = receiver.wait_for(|slot| slot.is_some()).await.map_err(|_| Error::Closed)?;
        slot.ok_or(Error::Closed)
    }

    /// 終了情報を返す。終了していなければ [`None`]。
    pub fn to_close_info(&self) -> Option<CloseInfo> {
        self.core.state.lock().ok().and_then(|state| state.to_close_info())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // 見張りは CONNECT ストリームが終わるまで動く。捨てるほうが先なら止める。
        self.watcher.abort();
        // 振り分け表から外さないと、以後このセッション宛が溜まり続ける。
        crate::presentation::connections::unregister_session(&self.connection, self.id);
    }
}

/// カプセルを DATA フレームに包む (RFC 9297 §3.1)。
///
/// HTTP/3 で要求の「データストリーム」は DATA フレームの中身を繋いだもので、
/// カプセルはそこに載る。素のまま HEADERS の後ろへ書くと、相手は知らない型の
/// フレームとして読み捨て、終了符号も終了予告も届かない。見出しとカプセルを
/// 1 つのバイト列にして 1 度に書くので、間で切れて継ぎ目がずれることはない。
fn frame_capsule(capsule: &Capsule<'_>) -> Result<Vec<u8>> {
    let mut encoded = vec![0u8; MAX_CLOSE_CAPSULE_LEN + CAPSULE_HEADER_ROOM];
    let mut writer = Writer::new(&mut encoded);
    encode_capsule(capsule, &mut writer)?;
    let capsule_len = writer.to_position();

    let mut framed = vec![0u8; capsule_len + CAPSULE_HEADER_ROOM];
    let mut writer = Writer::new(&mut framed);
    encode_http3_frame(&Http3Frame::Data { payload: &encoded[..capsule_len] }, &mut writer)?;
    let framed_len = writer.to_position();
    framed.truncate(framed_len);
    Ok(framed)
}

/// CONNECT ストリームへカプセルを 1 つ書き、失敗したらストリームをリセットする。
///
/// **途中まで書けたストリームを使い回さない。** [`write_all_within_deadline`] は
/// 期限で打ち切るので、窓を開けない相手にはカプセルを数バイトだけ書いた状態で
/// 返りうる。そのまま次のカプセルを書くと、切れたカプセルの尻に次のカプセルが
/// 継ぎ足されたバイト列が相手に届く。長さ前置のストリームでこれが起きると、相手は
/// 以後の境界をすべて取り違える — 溜めるべき値を型として読み、型として読むべき
/// バイトを長さとして読む。`send_drain` のあとに `close` を呼ぶ順序は普通にあるので、
/// 相手が窓を絞るだけで踏ませられる。
///
/// リセットするのは、CONNECT ストリームのリセットがそのまま「セッションを
/// 打ち切った」を意味するため (draft-ietf-webtrans-http3-16 §6)。相手は
/// 中途半端なバイト列を解こうとせずに済み、こちらも以後の書き込みが
/// `ClosedStream` で確実に失敗する。符号は `H3_REQUEST_CANCELLED` — この
/// ストリームが運んでいた要求を取り消した、という意味に載せる (RFC 9114 §8.1)。
async fn write_capsule_or_reset(send: &mut quinn::SendStream, capsule: &[u8]) -> Result<()> {
    let Err(error) = write_all_within_deadline(send, capsule).await else {
        return Ok(());
    };
    let code = quinn::VarInt::from_u64(Http3ErrorCode::RequestCancelled.to_u64())
        .unwrap_or(quinn::VarInt::from_u32(0));
    let _ = send.reset(code);
    Err(error)
}

/// CONNECT ストリームを見張り、終わったらセッションを畳む。
///
/// このストリームが閉じることがセッションの終わり
/// (draft-ietf-webtrans-http3-16 §6)。誰も読んでいないと、相手が閉じても受信側は
/// 待ち続ける。応用が [`Session::wait_closed`] を呼ぶかどうかに関わらず畳めるよう、
/// ここで見張る。呼ばないほうが普通で、`Arc<Session>` を並行に使う書き方では
/// そもそも呼べない。
///
/// 振り分け表から外すと受信キューの送り口が落ち、待っている読み手がすべて
/// [`Error::Closed`] で起きる。これが無いと、セッションごとにタスクが残り続ける。
async fn watch_connect_stream(
    mut connect_recv: quinn::RecvStream,
    connection: WebTransportConnection,
    session_id: SessionId,
    core: Arc<SessionCore>,
    closed: watch::Sender<Option<CloseInfo>>,
    draining: watch::Sender<bool>,
) {
    // カプセルは 1 つずつ読む。読み切ってから解くと、終了予告が届いた時点では
    // 分からず、セッションが終わるまで持ち越しになる。予告は「まだ使えるうちに
    // 知らせる」ためのものなので、それでは意味がない。
    //
    // 相手が要求ストリームに載せてはならないフレームを送ってきたら、仕様どおり
    // 接続ごと畳む (RFC 9114 §4.1、CLAUDE.md「接続エラーと定められたものは接続ごと畳む」)。
    // フロー制御の違反はセッションだけを畳む (draft-ietf-webtrans-http3-16 §5.6)。
    let outcome = serve_connect_stream(&mut connect_recv, &core, &draining).await;
    let info = match outcome {
        Ok(info) => info,
        Err(Error::Http3(Http3ErrorCode::FlowControlError)) => {
            abort_session(&core, &mut connect_recv).await;
            CloseInfo::default()
        }
        Err(Error::Http3(code)) => {
            close_connection(connection.peek_quinn(), code);
            CloseInfo::default()
        }
        // 終わり (FIN・リセット) も壊れたカプセルも、理由が読めないだけの終了。
        Err(_) => CloseInfo::default(),
    };
    // 状態機械もここで進める。応用が `wait_closed` を呼ばなくても、
    // `is_ready` が終わったセッションを「まだ使える」と言わないようにする。
    // 打ち切ったときは `Failed` に倒してあり、ここでは上書きされない。
    core.lock_state().record_close_received(info);
    core.record_ended(info);
    let _ = closed.send(Some(info));
    crate::presentation::connections::unregister_session(&connection, session_id);
}

/// CONNECT ストリームを読みながら、起こされたらフロー制御の更新を書く。
///
/// 読み取りと書き込みを 1 つのタスクにまとめるのは、更新を書くのをここだけに
/// するため。書き手が 1 つなら、取り出した順に書かれ、ワイヤ上の値は必ず増える。
/// 書いている間は読み取りが止まるが、捨てずに保留しているだけなので取りこぼさない。
async fn serve_connect_stream(
    connect_recv: &mut quinn::RecvStream,
    core: &SessionCore,
    draining: &watch::Sender<bool>,
) -> Result<CloseInfo> {
    let mut reader = DataStreamReader::new(connect_recv);
    let reading = read_until_closed(&mut reader, core, draining);
    tokio::pin!(reading);
    loop {
        tokio::select! {
            outcome = &mut reading => return outcome,
            () = core.wake.notified() => {
                if core.aborted.load(Ordering::Relaxed) {
                    return Err(Error::Http3(Http3ErrorCode::FlowControlError));
                }
                if let Err(error) = send_flow_updates(core).await {
                    // ストリームはリセット済み。相手から見てセッションは終わっている。
                    core.lock_state().record_aborted();
                    return Err(error);
                }
            }
        }
    }
}

/// 送るべきフロー制御の更新をすべて書く。
///
/// **決定と書き込みを同じ錠の中に置く。** 取り出しを錠の外でやると、`close` や
/// `send_drain` と並んだときに順序が崩れうる。終わり始めたセッションへは書かない —
/// 終了カプセルと FIN の後ろに継ぎ足すことになる。
async fn send_flow_updates(core: &SessionCore) -> Result<()> {
    let mut send = core.connect_send.lock().await;
    if !core.is_ready() {
        return Ok(());
    }
    while let Some(update) = core.take_flow_update() {
        let frame = frame_capsule(&to_capsule(update))?;
        write_capsule_or_reset(&mut send, &frame).await?;
    }
    Ok(())
}

/// フロー制御の更新をカプセルにする。
const fn to_capsule(update: FlowUpdate) -> Capsule<'static> {
    let (capsule_type, maximum) = match update {
        FlowUpdate::MaxData(maximum) => (capsule_types::WT_MAX_DATA, maximum),
        FlowUpdate::MaxStreams(StreamDirection::Bidirectional, maximum) => {
            (capsule_types::WT_MAX_STREAMS_BIDI, maximum)
        }
        FlowUpdate::MaxStreams(StreamDirection::Unidirectional, maximum) => {
            (capsule_types::WT_MAX_STREAMS_UNI, maximum)
        }
    };
    Capsule::FlowControl { capsule_type, maximum }
}

/// フロー制御の違反でセッションを打ち切る。
///
/// CONNECT ストリームを両方向とも `WT_FLOW_CONTROL_ERROR` で閉じる
/// (draft-ietf-webtrans-http3-16 §5.6 の "close the WebTransport session with a
/// WT_FLOW_CONTROL_ERROR error code")。HTTP/3 の符号で、終了カプセルの応用の符号
/// とは空間が違うので、ストリームのリセットで伝える (§6)。
async fn abort_session(core: &SessionCore, connect_recv: &mut quinn::RecvStream) {
    let code = quinn::VarInt::from_u64(Http3ErrorCode::FlowControlError.to_u64())
        .unwrap_or(quinn::VarInt::from_u32(0));
    let _ = connect_recv.stop(code);
    core.lock_state().record_aborted();
    let _ = core.connect_send.lock().await.reset(code);
}

/// 終了カプセルかストリームの終わりまで、カプセルを 1 つずつ読む。
///
/// 相手がリセットした場合も終わりに変わりはない。理由が読めないだけなので、
/// 呼び出し側はエラーを既定の終了情報として扱う。`Error::Http3` は相手の違反で、
/// `FlowControlError` ならセッションだけ、それ以外は接続ごと畳む印。
async fn read_until_closed(
    reader: &mut DataStreamReader<'_>,
    core: &SessionCore,
    draining: &watch::Sender<bool>,
) -> Result<CloseInfo> {
    loop {
        let capsule_type = reader.read_var_int().await?;
        let length = reader.read_var_int().await?;
        match capsule_type {
            capsule_types::CLOSE_WEBTRANSPORT_SESSION => {
                let value = read_close_capsule_value(reader, length).await?;
                return Ok(read_close_value(&value).unwrap_or_default());
            }
            capsule_types::DRAIN_WEBTRANSPORT_SESSION => {
                // 値は空と決まっている (draft-ietf-webtrans-http3-16 §4.7)。
                if length != 0 {
                    return Ok(CloseInfo::default());
                }
                let _ = draining.send(true);
            }
            // フロー制御が無効なら読み飛ばす。値が壊れていても咎めない —
            // 「無視しなければならない」(§5.1 の MUST)。
            kind if FLOW_CONTROL_CAPSULE_TYPES.contains(&kind) && core.lock_flow().is_enabled() => {
                let maximum = read_flow_control_value(reader, length).await?;
                apply_flow_control_capsule(core, kind, maximum)?;
            }
            // 「受け取ったらセッションエラーとして扱わなければならない」(§5.4)。
            // 符号は定められていないので、フロー制御の違反として畳む。
            kind if PROHIBITED_CAPSULE_TYPES.contains(&kind) => {
                return Err(Error::Http3(Http3ErrorCode::FlowControlError));
            }
            // RFC 9297 §3.2 は、知らない型のカプセルを「黙って捨て、**読み飛ばして
            // 次のカプセルを解く**」ことを MUST として求める。長さが大きいことを
            // 理由に打ち切ると次が読めなくなるので、確保せずに読み進める。
            _ => reader.discard(length).await?,
        }
    }
}

/// フロー制御のカプセルの値 (可変長整数 1 つ) を読む。
///
/// 可変長整数は高々 8 バイト。それを超える申告や、値を埋めきらない整数は壊れた
/// カプセルで、フロー制御の違反として畳む。
async fn read_flow_control_value(reader: &mut DataStreamReader<'_>, length: u64) -> Result<u64> {
    const MAX_VAR_INT_LEN: u64 = 8;
    if length > MAX_VAR_INT_LEN {
        return Err(Error::Http3(Http3ErrorCode::FlowControlError));
    }
    let mut value = [0u8; MAX_VAR_INT_LEN as usize];
    let value = &mut value[..length as usize];
    reader.read_exact(value).await?;
    decode_flow_control_value(value).map_err(|_| Error::Http3(Http3ErrorCode::FlowControlError))
}

/// 相手のフロー制御のカプセルを勘定へ反映し、待っている送り手を起こす。
fn apply_flow_control_capsule(core: &SessionCore, capsule_type: u64, maximum: u64) -> Result<()> {
    {
        let mut flow = core.lock_flow();
        match capsule_type {
            capsule_types::WT_MAX_DATA => flow.record_peer_max_data(maximum)?,
            capsule_types::WT_MAX_STREAMS_BIDI => {
                flow.record_peer_max_streams(StreamDirection::Bidirectional, maximum)?;
            }
            capsule_types::WT_MAX_STREAMS_UNI => {
                flow.record_peer_max_streams(StreamDirection::Unidirectional, maximum)?;
            }
            capsule_types::WT_STREAMS_BLOCKED_BIDI | capsule_types::WT_STREAMS_BLOCKED_UNI => {
                flow.record_peer_streams_blocked(maximum)?;
            }
            // WT_DATA_BLOCKED は調整と診断のための知らせで、応じる義務はない (§5.6.5)。
            // 上限は読んだぶんだけ既に広げている。
            _ => {}
        }
    }
    core.credit.notify_waiters();
    Ok(())
}

/// 終了カプセルの値を読む。
///
/// これだけは 1 つのまとまりとして解くので溜める。RFC 9297 §3.2 は値を丸ごと
/// 溜めるのを避けるよう勧めるが、それはフロー制御の窓を食い潰して行き詰まる
/// 恐れがあるため。上限は 4 KiB で、どのフロー制御の窓よりはるかに小さい。
/// 申告がそれを超えるなら終了カプセルとして不正なので、そこで打ち切る。
/// 確保は受信量に追従させる。
async fn read_close_capsule_value(
    reader: &mut DataStreamReader<'_>,
    length: u64,
) -> Result<Vec<u8>> {
    let length = usize::try_from(length).map_err(|_| Error::Closed)?;
    if length > MAX_CLOSE_CAPSULE_LEN {
        return Err(Error::Closed);
    }
    reader.read_exactly(length).await
}

/// CONNECT ストリームから読み切る最大バイト数。
///
/// 本来ここに来るのは終了カプセル 1 つだけ。上限を置くのは、相手が延々と
/// 送り続けた場合にメモリを食い潰されないため。
const MAX_CLOSE_CAPSULE_LEN: usize = 4096;

/// 型と長さ (どちらも最大 8 バイトの可変長整数) を置く余白。
const CAPSULE_HEADER_ROOM: usize = 16;

// 応用が渡せる終了理由の上限は、ワイヤの上限と一致していなければならない。
// ずれると、通した理由が符号化で弾かれる。
const _: () = assert!(
    crate::domain::entities::sessions::MAX_CLOSE_REASON_LEN
        == crate::infrastructure::codecs::capsules::MAX_CLOSE_REASON_LEN
);

/// 終了理由が仕様の長さに収まっているかを確かめる。
///
/// draft-ietf-webtrans-http3-16 §6 は 1024 バイトを上限とする。切り詰めると
/// 相手が読む理由が呼び出し側の意図と変わるので、弾いて呼び直させる。
/// 弾いた時点では状態を進めていないので、短くすればそのまま閉じられる。
fn verify_close_reason(reason: &str) -> Result<()> {
    if reason.len() > crate::domain::entities::sessions::MAX_CLOSE_REASON_LEN {
        return Err(Error::Codec(crate::domain::errors::CodecError::MalformedField));
    }
    Ok(())
}

// 仕様上許される最長の終了理由が入らないと、正当なカプセルを読み落とす。
const _: () = assert!(
    MAX_CLOSE_CAPSULE_LEN >= 4 + crate::infrastructure::codecs::capsules::MAX_CLOSE_REASON_LEN
);

/// 終了カプセルの値から終了情報を取り出す。
fn read_close_value(value: &[u8]) -> Option<CloseInfo> {
    let close = decode_close_session(value).ok()?;
    Some(CloseInfo::new(close.error_code, close.reason))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_the_port_from_the_authority() {
        assert_eq!(SessionConfig::new("example.com:4433", "/").to_server_name(), "example.com");
        assert_eq!(SessionConfig::new("example.com", "/").to_server_name(), "example.com");
    }

    #[test]
    fn keeps_an_ipv6_literal_intact_when_it_has_no_port() {
        assert_eq!(SessionConfig::new("[::1]", "/").to_server_name(), "[::1]");
    }

    #[test]
    fn keeps_the_default_config_usable_without_an_origin() {
        let config = SessionConfig::new("example.com:4433", "/echo");
        assert_eq!(config.origin, None);
        assert_eq!(config.max_sessions, 1);
        assert_eq!(config.with_origin("https://example.com").origin, Some("https://example.com"));
        assert_eq!(config.with_max_sessions(4).max_sessions, 4);
    }

    use crate::infrastructure::codecs::capsules::MAX_CLOSE_REASON_LEN;

    /// 終了カプセルの**値**だけを組み立てる。型と長さは見張り役が先に読む。
    fn build_close_value(code: u32, reason: &str) -> Vec<u8> {
        let mut value = code.to_be_bytes().to_vec();
        value.extend_from_slice(reason.as_bytes());
        value
    }

    #[test]
    fn reads_the_code_and_reason_out_of_a_close_value() {
        let info = read_close_value(&build_close_value(7, "done")).expect("valid value");
        assert_eq!(info.code, 7);
        assert_eq!(info.to_reason(), "done");
    }

    #[test]
    fn rejects_a_close_value_too_short_for_the_code() {
        assert_eq!(read_close_value(&[0x00, 0x01]), None);
    }

    #[test]
    fn accepts_a_close_reason_at_the_maximum_length() {
        let reason = "a".repeat(MAX_CLOSE_REASON_LEN);
        assert!(read_close_value(&build_close_value(1, &reason)).is_some());
    }

    #[test]
    fn rejects_a_close_reason_beyond_the_maximum() {
        // 上限は相手が申告する長さ。超えたぶんを黙って切り詰めると、
        // 理由の中身で判断する応用が別の値を見る。
        let reason = "a".repeat(MAX_CLOSE_REASON_LEN + 1);
        assert_eq!(read_close_value(&build_close_value(1, &reason)), None);
    }
}
