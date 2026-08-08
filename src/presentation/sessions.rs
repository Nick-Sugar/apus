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
//! 閉じるとセッションも終わる (draft-ietf-webtrans-http3 §5)。終了カプセルもここへ書く。
//! 使わなくても開いたまま抱えるのはそのため。

use crate::application::use_cases::send_datagrams::{measure_capacity, write_datagram_payload};
use crate::domain::entities::sessions::{CloseInfo, Session as SessionEntity, SessionState};
use crate::domain::errors::{Error, Result};
use crate::domain::values::session_ids::SessionId;
use crate::domain::values::stream_ids::StreamDirection;
use crate::infrastructure::codecs::buffers::{Reader, Writer};
use crate::infrastructure::codecs::capsules::{Capsule, CloseSession, encode_capsule};
use crate::infrastructure::codecs::http3_frames::{
    encode_web_transport_stream_header, encode_web_transport_unidirectional_header,
};
use crate::infrastructure::http3::dispatchers::{BidirectionalStream, SessionInboxReader};
use crate::presentation::connections::WebTransportConnection;
use crate::presentation::streams::{RecvStream, SendStream};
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
            Some((host, port)) if port.chars().all(|digit| digit.is_ascii_digit()) => host,
            _ => self.authority,
        }
    }
}

/// 確立した WebTransport セッション。
///
/// 受信の 3 経路は別々の錠で守る。1 つにまとめると、データグラムを待っている間
/// ストリームを受け取れなくなる。待ちながら錠を握り続けるため、片方が来るまで
/// もう片方が進めない。エコーサーバのように両方を並行に扱う使い方は普通なので、
/// ここは分けておく必要がある。
#[derive(Debug)]
pub struct Session {
    connection: WebTransportConnection,
    entity: SessionEntity,
    connect_send: quinn::SendStream,
    datagrams: AsyncMutex<DatagramInbox>,
    bidirectional: AsyncMutex<BidirectionalInbox>,
    unidirectional: AsyncMutex<UnidirectionalInbox>,
    /// 相手がセッションを閉じたら埋まる。
    closed: watch::Receiver<Option<CloseInfo>>,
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
        let (sender, closed) = watch::channel(None);
        let watcher = tokio::spawn(watch_connect_stream(
            connect_recv,
            connection.clone(),
            entity.to_id(),
            sender,
        ));
        Self {
            connection,
            entity,
            connect_send,
            datagrams: AsyncMutex::new(inbox.datagrams),
            bidirectional: AsyncMutex::new(inbox.bidirectional),
            unidirectional: AsyncMutex::new(inbox.unidirectional),
            closed,
            watcher,
        }
    }

    /// セッション ID を返す。CONNECT ストリームのストリーム ID と同じ。
    pub const fn to_id(&self) -> SessionId {
        self.entity.to_id()
    }

    /// 現在の状態を返す。
    pub const fn to_state(&self) -> SessionState {
        self.entity.to_state()
    }

    /// 通信できる状態かを判定する。
    pub const fn is_ready(&self) -> bool {
        self.entity.to_state().allows_traffic()
    }

    /// データグラムを送れるかを判定する。
    pub const fn accepts_datagrams(&self) -> bool {
        self.entity.accepts_datagrams()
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
    const fn verify_ready(&self) -> Result<()> {
        if !self.is_ready() {
            return Err(Error::Closed);
        }
        Ok(())
    }

    // --- 終了 ---

    /// セッションを閉じる。
    ///
    /// CLOSE_WEBTRANSPORT_SESSION カプセルを CONNECT ストリームへ書いてから
    /// FIN を立てる (draft-ietf-webtrans-http3 §5)。QUIC 接続そのものは閉じないので、
    /// 同じ接続の他のセッションは生き続ける。
    pub async fn close(&mut self, code: u32, reason: &str) -> Result<()> {
        if self.entity.to_state().is_terminal() {
            return Ok(());
        }
        self.entity.record_close_sent(CloseInfo::new(code, reason))?;

        let mut buffer = vec![0u8; reason.len() + 32];
        let mut writer = Writer::new(&mut buffer);
        encode_capsule(
            &Capsule::CloseSession(CloseSession { error_code: code, reason }),
            &mut writer,
        )?;
        let written = writer.to_position();

        self.connect_send.write_all(&buffer[..written]).await?;
        self.connect_send.finish()?;
        self.entity.finish();
        Ok(())
    }

    /// 相手がセッションを閉じるまで待ち、終了情報を返す。
    ///
    /// 既に閉じていれば待たずに返る。CONNECT ストリームを読むのは内部の見張り役で、
    /// ここはその結果を受け取るだけ。読み手が 2 つあると取り合いになる。
    pub async fn wait_closed(&mut self) -> Result<CloseInfo> {
        let info = {
            let mut receiver = self.closed.clone();
            let slot = receiver
                .wait_for(|slot| slot.is_some())
                .await
                .map_err(|_| Error::Closed)?;
            slot.ok_or(Error::Closed)?
        };
        self.entity.record_close_received(info);
        Ok(info)
    }

    /// 終了情報を返す。終了していなければ [`None`]。
    pub const fn to_close_info(&self) -> Option<CloseInfo> {
        self.entity.to_close_info()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // 見張りは CONNECT ストリームが終わるまで動く。捨てるほうが先なら止める。
        self.watcher.abort();
        // 振り分け表から外さないと、以後このセッション宛が溜まり続ける。
        crate::presentation::connections::unregister_session(&self.connection, self.entity.to_id());
    }
}

/// CONNECT ストリームを見張り、終わったらセッションを畳む。
///
/// このストリームが閉じることがセッションの終わり
/// (draft-ietf-webtrans-http3 §5)。誰も読んでいないと、相手が閉じても受信側は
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
    closed: watch::Sender<Option<CloseInfo>>,
) {
    // 相手がリセットした場合も終わりに変わりはない。理由が読めないだけ。
    let body = connect_recv.read_to_end(MAX_CLOSE_CAPSULE_LEN).await.unwrap_or_default();
    let _ = closed.send(Some(read_close_capsule(&body).unwrap_or_default()));
    crate::presentation::connections::unregister_session(&connection, session_id);
}

/// CONNECT ストリームから読み切る最大バイト数。
///
/// 本来ここに来るのは終了カプセル 1 つだけ。上限を置くのは、相手が延々と
/// 送り続けた場合にメモリを食い潰されないため。
const MAX_CLOSE_CAPSULE_LEN: usize = 4096;

// 仕様上許される最長の終了理由が入らないと、正当なカプセルを読み落とす。
const _: () = assert!(
    MAX_CLOSE_CAPSULE_LEN >= 4 + crate::infrastructure::codecs::capsules::MAX_CLOSE_REASON_LEN
);

/// 終了カプセルを読む。カプセルがなければ [`None`]。
fn read_close_capsule(body: &[u8]) -> Option<CloseInfo> {
    let mut reader = Reader::new(body);
    while !reader.is_empty() {
        let capsule =
            crate::infrastructure::codecs::capsules::decode_capsule(&mut reader).ok()?;
        if let Capsule::CloseSession(close) = capsule {
            return Some(CloseInfo::new(close.error_code, close.reason));
        }
    }
    None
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

    #[test]
    fn reads_a_close_capsule_out_of_the_connect_stream() {
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_capsule(
            &Capsule::CloseSession(CloseSession { error_code: 7, reason: "done" }),
            &mut writer,
        )
        .expect("room");
        let written = writer.to_position();

        let info = read_close_capsule(&buffer[..written]).expect("has a capsule");
        assert_eq!(info.code, 7);
        assert_eq!(info.to_reason(), "done");
    }

    #[test]
    fn treats_a_connect_stream_that_just_ends_as_a_plain_close() {
        assert_eq!(read_close_capsule(&[]), None);
    }

    #[test]
    fn ignores_capsules_that_are_not_the_close() {
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_capsule(&Capsule::DrainSession, &mut writer).expect("room");
        let written = writer.to_position();
        assert_eq!(read_close_capsule(&buffer[..written]), None);
    }

    #[test]
    fn round_trips_a_close_reason_at_the_maximum_length() {
        let reason = "a".repeat(crate::infrastructure::codecs::capsules::MAX_CLOSE_REASON_LEN);
        let mut buffer = vec![0u8; MAX_CLOSE_CAPSULE_LEN];
        let mut writer = Writer::new(&mut buffer);
        encode_capsule(
            &Capsule::CloseSession(CloseSession { error_code: 1, reason: &reason }),
            &mut writer,
        )
        .expect("fits within the read cap");
        let written = writer.to_position();
        assert!(read_close_capsule(&buffer[..written]).is_some());
    }
}
