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

use crate::application::use_cases::send_datagrams::{measure_capacity, write_datagram_payload};
use crate::domain::entities::sessions::{CloseInfo, Session as SessionEntity, SessionState};
use crate::domain::errors::{Error, Result};
use crate::domain::values::session_ids::SessionId;
use crate::domain::values::stream_ids::StreamDirection;
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::capsules::{
    Capsule, CloseSession, capsule_types, decode_close_session, encode_capsule,
};
use crate::infrastructure::http3::readers::{read_exactly, read_var_int};
use crate::infrastructure::codecs::http3_frames::{
    encode_web_transport_stream_header, encode_web_transport_unidirectional_header,
};
use crate::infrastructure::http3::dispatchers::{BidirectionalStream, SessionInboxReader};
use crate::presentation::connections::WebTransportConnection;
use crate::presentation::streams::{RecvStream, SendStream};
use std::sync::{Arc, Mutex};
use tokio::sync::{Mutex as AsyncMutex, watch};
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
    /// 同時に開く WebTransport セッション数の上限として相手に伝える値。
    pub max_sessions: u64,
}

impl<'a> SessionConfig<'a> {
    /// 接続先だけを指定して既定値で組み立てる。
    pub const fn new(authority: &'a str, path: &'a str) -> Self {
        Self { authority, path, origin: None, max_sessions: 1 }
    }

    /// `origin` ヘッダを設定する。
    pub const fn with_origin(mut self, origin: &'a str) -> Self {
        self.origin = Some(origin);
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
            // `examples/browser_echo.rs` の `strip_port` と判定が食い違う。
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
    /// 状態機械。見張り役と共有する。
    state: Arc<Mutex<SessionEntity>>,
    /// CONNECT ストリームの送信側。終了カプセルを書く先。
    connect_send: AsyncMutex<quinn::SendStream>,
    datagrams: AsyncMutex<DatagramInbox>,
    bidirectional: AsyncMutex<BidirectionalInbox>,
    unidirectional: AsyncMutex<UnidirectionalInbox>,
    /// 相手がセッションを閉じたら埋まる。
    closed: watch::Receiver<Option<CloseInfo>>,
    /// 相手が終了を予告したら立つ。
    draining: watch::Receiver<bool>,
    /// CONNECT ストリームの見張り。セッションを捨てるときに止める。
    watcher: JoinHandle<()>,
}

/// このセッション宛のデータグラムを待つ受け口。溢れたぶんは届かない。
type DatagramInbox = tokio::sync::mpsc::Receiver<Vec<u8>>;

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
    ) -> Self {
        let id = entity.to_id();
        let state = Arc::new(Mutex::new(entity));
        let (sender, closed) = watch::channel(None);
        let (drain_sender, draining) = watch::channel(false);
        let watcher = tokio::spawn(watch_connect_stream(
            connect_recv,
            connection.clone(),
            id,
            Arc::clone(&state),
            sender,
            drain_sender,
        ));
        Self {
            connection,
            id,
            state,
            connect_send: AsyncMutex::new(connect_send),
            datagrams: AsyncMutex::new(inbox.datagrams),
            bidirectional: AsyncMutex::new(inbox.bidirectional),
            unidirectional: AsyncMutex::new(inbox.unidirectional),
            closed,
            draining,
            watcher,
        }
    }

    /// セッション ID を返す。CONNECT ストリームのストリーム ID と同じ。
    pub const fn to_id(&self) -> SessionId {
        self.id
    }

    /// 現在の状態を返す。
    ///
    /// 錠が毒されるのは、握ったまま panic したときだけ。守っている区間は代入と
    /// 判定しかなく panic しないので、起きたなら状態はもう信用できない。失敗と見る。
    pub fn to_state(&self) -> SessionState {
        self.state.lock().map_or(SessionState::Failed, |state| state.to_state())
    }

    /// 通信できる状態かを判定する。
    pub fn is_ready(&self) -> bool {
        self.to_state().allows_traffic()
    }

    /// データグラムを送れるかを判定する。
    pub fn accepts_datagrams(&self) -> bool {
        self.state.lock().is_ok_and(|state| state.accepts_datagrams())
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
        let mut payload = vec![0u8; data.len() + 8];
        let written = write_datagram_payload(self.to_id(), data, &mut payload)?;
        payload.truncate(written);
        self.connection.peek_quinn().send_datagram(payload.into())?;
        Ok(())
    }

    /// このセッション宛のデータグラムを 1 通受け取る。
    ///
    /// 他のセッション宛は接続側で振り分けられるので、ここには来ない。
    pub async fn read_datagram(&self) -> Result<Vec<u8>> {
        let mut inbox = self.datagrams.lock().await;
        inbox.recv().await.ok_or(Error::Closed)
    }

    // --- ストリーム ---

    /// 双方向ストリームを開く。
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream)> {
        self.verify_ready()?;
        let (mut send, receive) = self.connection.peek_quinn().open_bi().await?;
        self.write_stream_header(&mut send, StreamDirection::Bidirectional).await?;
        Ok((SendStream::new(send), RecvStream::new(receive)))
    }

    /// 単方向ストリームを開く。
    pub async fn open_uni(&self) -> Result<SendStream> {
        self.verify_ready()?;
        let mut send = self.connection.peek_quinn().open_uni().await?;
        self.write_stream_header(&mut send, StreamDirection::Unidirectional).await?;
        Ok(SendStream::new(send))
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
        send.write_all(&buffer[..written]).await?;
        Ok(())
    }

    /// 相手が開いた双方向ストリームを受け取る。
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream)> {
        let mut inbox = self.bidirectional.lock().await;
        let (send, receive) = inbox.recv().await.ok_or(Error::Closed)?;
        Ok((SendStream::new(send), RecvStream::new(receive)))
    }

    /// 相手が開いた単方向ストリームを受け取る。
    pub async fn accept_uni(&self) -> Result<RecvStream> {
        let mut inbox = self.unidirectional.lock().await;
        let receive = inbox.recv().await.ok_or(Error::Closed)?;
        Ok(RecvStream::new(receive))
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
        if let Ok(mut state) = self.state.lock() {
            state.finish();
        }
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
        if let Ok(mut state) = self.state.lock() {
            state.record_aborted();
        }
        crate::presentation::connections::unregister_session(&self.connection, self.id);
    }

    /// 状態を「終了処理中」へ進める。既に進んでいれば [`false`]。
    ///
    /// 判定と遷移を 1 つの錠の中で済ませる。分けると、同時に呼ばれたときに
    /// 両方が通ってカプセルを 2 度書く。
    fn begin_closing(&self, info: CloseInfo) -> Result<bool> {
        let Ok(mut state) = self.state.lock() else {
            return Err(Error::Closed);
        };
        if state.to_state() != SessionState::Established {
            return Ok(false);
        }
        state.record_close_sent(info)?;
        Ok(true)
    }

    /// 終了カプセルを CONNECT ストリームへ書き、FIN を立てる。
    async fn write_close_capsule(&self, code: u32, reason: &str) -> Result<()> {
        let mut buffer = vec![0u8; reason.len() + 32];
        let mut writer = Writer::new(&mut buffer);
        encode_capsule(
            &Capsule::CloseSession(CloseSession { error_code: code, reason }),
            &mut writer,
        )?;
        let written = writer.to_position();

        let mut send = self.connect_send.lock().await;
        send.write_all(&buffer[..written]).await?;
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
    /// [`WebTransportConnection::send_goaway`]:
    ///     crate::presentation::connections::WebTransportConnection::send_goaway
    pub async fn send_drain(&self) -> Result<()> {
        let mut buffer = [0u8; DRAIN_CAPSULE_LEN];
        let mut writer = Writer::new(&mut buffer);
        encode_capsule(&Capsule::DrainSession, &mut writer)?;
        let written = writer.to_position();

        let mut send = self.connect_send.lock().await;
        send.write_all(&buffer[..written]).await?;
        Ok(())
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
        self.state.lock().ok().and_then(|state| state.to_close_info())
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
    state: Arc<Mutex<SessionEntity>>,
    closed: watch::Sender<Option<CloseInfo>>,
    draining: watch::Sender<bool>,
) {
    // カプセルは 1 つずつ読む。読み切ってから解くと、終了予告が届いた時点では
    // 分からず、セッションが終わるまで持ち越しになる。予告は「まだ使えるうちに
    // 知らせる」ためのものなので、それでは意味がない。
    let info = read_until_closed(&mut connect_recv, &draining).await;
    // 状態機械もここで進める。応用が `wait_closed` を呼ばなくても、
    // `is_ready` が終わったセッションを「まだ使える」と言わないようにする。
    if let Ok(mut state) = state.lock() {
        state.record_close_received(info);
    }
    let _ = closed.send(Some(info));
    crate::presentation::connections::unregister_session(&connection, session_id);
}

/// 終了カプセルかストリームの終わりまで、カプセルを 1 つずつ読む。
///
/// 相手がリセットした場合も終わりに変わりはない。理由が読めないだけ。
async fn read_until_closed(
    connect_recv: &mut quinn::RecvStream,
    draining: &watch::Sender<bool>,
) -> CloseInfo {
    loop {
        let Ok(capsule_type) = read_var_int(connect_recv).await else {
            return CloseInfo::default();
        };
        let Ok(length) = read_var_int(connect_recv).await else {
            return CloseInfo::default();
        };
        match capsule_type {
            capsule_types::CLOSE_WEBTRANSPORT_SESSION => {
                let Ok(value) = read_close_capsule_value(connect_recv, length).await else {
                    return CloseInfo::default();
                };
                return read_close_value(&value).unwrap_or_default();
            }
            capsule_types::DRAIN_WEBTRANSPORT_SESSION => {
                // 値は空と決まっている (draft-ietf-webtrans-http3-16 §4.7)。
                if length != 0 || discard_capsule_value(connect_recv, length).await.is_err() {
                    return CloseInfo::default();
                }
                let _ = draining.send(true);
            }
            _ => {
                if discard_capsule_value(connect_recv, length).await.is_err() {
                    return CloseInfo::default();
                }
            }
        }
    }
}

/// 終了カプセルの値を読む。
///
/// これだけは 1 つのまとまりとして解くので溜める。RFC 9297 §3.2 は値を丸ごと
/// 溜めるのを避けるよう勧めるが、それはフロー制御の窓を食い潰して行き詰まる
/// 恐れがあるため。上限は 4 KiB で、どのフロー制御の窓よりはるかに小さい。
/// 申告がそれを超えるなら終了カプセルとして不正なので、そこで打ち切る。
async fn read_close_capsule_value(
    connect_recv: &mut quinn::RecvStream,
    length: u64,
) -> Result<Vec<u8>> {
    let length = usize::try_from(length).map_err(|_| Error::Closed)?;
    if length > MAX_CLOSE_CAPSULE_LEN {
        return Err(Error::Closed);
    }
    // 確保は受信量に追従させる。上限が 4 KiB でも、申告だけでセッションごとに
    // 掴ませられる形は残す理由がない。
    read_exactly(connect_recv, length).await
}

/// 値を長さぶん読み捨てる。確保はしない。
///
/// RFC 9297 §3.2 は、知らない型のカプセルを「黙って捨て、**読み飛ばして次の
/// カプセルを解く**」ことを MUST として求める。長さが大きいことを理由に打ち切ると
/// 次が読めなくなるので、要求に反する。読み進めるだけならメモリは一定で済むので、
/// 上限を置く理由もない。
async fn discard_capsule_value(connect_recv: &mut quinn::RecvStream, length: u64) -> Result<()> {
    let mut scratch = [0u8; DISCARD_CHUNK_LEN];
    let mut remaining = length;
    while remaining > 0 {
        let take = usize::try_from(remaining.min(DISCARD_CHUNK_LEN as u64))
            .unwrap_or(DISCARD_CHUNK_LEN);
        connect_recv.read_exact(&mut scratch[..take]).await?;
        remaining -= take as u64;
    }
    Ok(())
}

/// CONNECT ストリームから読み切る最大バイト数。
///
/// 本来ここに来るのは終了カプセル 1 つだけ。上限を置くのは、相手が延々と
/// 送り続けた場合にメモリを食い潰されないため。
const MAX_CLOSE_CAPSULE_LEN: usize = 4096;

/// 終了予告カプセルを組み立てる作業バッファの大きさ。
///
/// 型 (4 バイトの可変長整数) と長さ 0 で 5 バイト。
const DRAIN_CAPSULE_LEN: usize = 16;

/// 知らないカプセルを読み捨てるときの 1 回ぶん。
const DISCARD_CHUNK_LEN: usize = 1024;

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
