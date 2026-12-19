//! WebTransport のストリーム。
//!
//! quinn のストリームを包み、見出し (信号値とセッション ID) を書き終えた後の
//! 状態だけを公開する。利用者はアプリケーションデータの読み書きだけを考えればよい。
//!
//! エラーコードは WebTransport の応用定義値 (`u32`) で受け渡す。QUIC の値域
//! (62 ビット) より狭いのは、W3C WebTransport の `streamErrorCode` がその範囲だから。
//! **ワイヤには写した値を載せる** (draft-ietf-webtrans-http3-16 §4.4)。素のまま
//! 渡すと、応用の `0x10c` が相手には `H3_REQUEST_CANCELLED` として届く。
//! 写し方は [`application_codes`] にある。
//!
//!
//! # セッションが終われば配下のストリームも終わる
//!
//! draft-ietf-webtrans-http3-16 §6 は、セッションが終わったら "the endpoint MUST
//! reset the send side and abort reading on the receive side of all unidirectional
//! and bidirectional streams associated with the session" using `WT_SESSION_GONE`
//! と求める。これが無いと、相手のセッションが終わっても `read` が返らず、
//! 読み手のタスクが残り続ける。
//!
//! どのストリームもセッションの終わりを見張っていて、待っている読み書きは
//! その場で `WT_SESSION_GONE` を出して [`Error::Closed`] で返る。
//! shortcut: 読み書きしていない間に終わったストリームは、次の操作か手放した
//! ときに出す。即座に出すには各ストリームを共有の錠に入れて外から畳む形が要る。
//! 相手を待たせるのは応用が握ったまま放置したストリームだけなので後回しにした。
//!
//! # セッション単位のフロー制御 (draft-ietf-webtrans-http3-16 §5.4)
//!
//! 書く前にセッションの枠を取り、読んだぶんを数える。枠が尽きた書き込みは、相手が
//! `WT_MAX_DATA` で広げるまで待つ。**期限は置かない** — 背圧そのもので、QUIC の
//! 窓で止まるのと同じ扱い ([`SendStream::write_all`])。フロー制御が無効なら
//! (ブラウザ相手がそう) 何も数えない。
//!
//! # tokio の `AsyncRead` / `AsyncWrite`
//!
//! どちらのストリームも実装している (#19)。`tokio::io::copy` や
//! `tokio_util::codec::Framed` にそのまま渡せる。上の 2 つ (セッションの終わりと
//! フロー制御) は poll 型でも同じように効く。エラーは [`std::io::Error`] に包んで
//! 返し、中身は [`Error`] なので `get_ref` から `downcast_ref` で取り出せる
//! (相手のリセット・受信打ち切りは [`std::io::ErrorKind::ConnectionReset`]、
//! セッションの終わりは [`std::io::ErrorKind::NotConnected`])。
//!
//! `write_all`・`read`・`read_exact`・`read_to_end` は同名の固有メソッドが先に
//! 選ばれる。`AsyncWriteExt` などの側を呼ぶなら `AsyncReadExt::read(&mut stream, ..)`
//! のようにトレイト名で呼ぶこと。
//!
//! [`application_codes`]: crate::domain::values::application_codes

use crate::domain::entities::sessions::CloseInfo;
use crate::domain::errors::{Error, Result};
use crate::domain::values::application_codes::{
    SESSION_GONE_CODE, decode_application_code, encode_application_code,
};
use crate::domain::values::stream_ids::StreamDirection;
use crate::presentation::sessions::SessionCore;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Weak;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

/// セッションの終わりを知らせる口。終了情報が入るか、送り口が落ちたら終わり。
pub(crate) type SessionWatch = watch::Receiver<Option<CloseInfo>>;

/// ストリーム送信側。
#[derive(Debug)]
pub struct SendStream {
    inner: quinn::SendStream,
    session: SessionWatch,
    /// フロー制御の勘定。ストリームがセッションを生かし続けないよう弱参照で持つ。
    core: Weak<SessionCore>,
    /// poll 型の書き込みで取ったまま、まだ書いていない枠。`poll_write` が
    /// `Pending` で返るたびに取り直すと、書かない枠を取り続けて相手の窓を食う。
    reserved: usize,
    /// poll 型で待っているセッションの終わり。
    ended: Option<Waiting>,
    /// poll 型で待っている枠の広がり。
    credit: Option<Waiting>,
}

impl SendStream {
    /// quinn のストリームを包む。見出しは書き終えていること。
    pub(crate) const fn new(
        inner: quinn::SendStream,
        session: SessionWatch,
        core: Weak<SessionCore>,
    ) -> Self {
        Self { inner, session, core, reserved: 0, ended: None, credit: None }
    }

    /// poll 型の書き込みに使う枠を、最大 `wanted` バイトぶん用意する。
    ///
    /// 確かめる前に待ちを登録する理由は [`SendStream::write_all`] の側と同じ —
    /// 後に登録すると、確かめた直後に届いた更新を取り逃す。
    fn poll_credit(&mut self, cx: &mut Context<'_>, wanted: usize) -> Poll<usize> {
        let Some(core) = self.core.upgrade() else {
            return Poll::Ready(wanted);
        };
        loop {
            if self.reserved > 0 {
                return Poll::Ready(self.reserved.min(wanted));
            }
            if let Some(waiting) = &mut self.credit {
                ready!(waiting.poll(cx));
                self.credit = None;
            }
            let notified = std::sync::Arc::clone(&core);
            let mut waiting = Waiting::new(async move { notified.wait_for_credit().await });
            if waiting.poll(cx).is_ready() {
                continue;
            }
            self.reserved = core.reserve_data(wanted);
            if self.reserved == 0 {
                self.credit = Some(waiting);
                return Poll::Pending;
            }
        }
    }

    /// すべて書き込む。
    ///
    /// 相手が受信を打ち切っていれば [`Error::Application`] で、符号は応用の値へ
    /// 戻してある。
    /// セッションが終わっていれば `WT_SESSION_GONE` でリセットして [`Error::Closed`]。
    ///
    /// # 相手が窓を広げるまで待つ
    ///
    /// フロー制御が有効なら、セッション全体で許されたバイト数ぶんずつ書く。尽きたら
    /// 相手の `WT_MAX_DATA` を待つ (draft-ietf-webtrans-http3-16 §5.6.4)。
    /// **期限は置かない。** 背圧そのもので、QUIC の窓で止まるのと同じ扱い。待ちを
    /// 嫌う応用は自分で [`tokio::time::timeout`] を掛けること。
    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        let mut rest = data;
        while !rest.is_empty() {
            let granted = self.wait_for_credit(rest.len()).await?;
            let (chunk, tail) = rest.split_at(granted);
            self.write_chunk(chunk).await?;
            rest = tail;
        }
        Ok(())
    }

    /// セッションの枠を最大 `wanted` バイト取る。尽きていれば広がるまで待つ。
    ///
    /// 取った枠は書き切れなくても戻さない。相手が数えるのは実際に届いた量なので、
    /// こちらが多めに数えるぶんには上限を破らない。
    async fn wait_for_credit(&mut self, wanted: usize) -> Result<usize> {
        // セッションが捨てられていれば数える相手もいない。書き込みのほうが
        // セッションの終わりを見て失敗する。
        let Some(core) = self.core.upgrade() else {
            return Ok(wanted);
        };
        loop {
            // 確かめる前に待ちを作る。後に作ると、確かめた直後に届いた更新を取り逃す。
            let widened = core.wait_for_credit();
            let granted = core.reserve_data(wanted);
            if granted > 0 {
                return Ok(granted);
            }
            tokio::select! {
                biased;
                () = wait_session_end(&mut self.session) => {
                    let _ = self.inner.reset(session_gone());
                    return Err(Error::Closed);
                }
                () = widened => {}
            }
        }
    }

    /// 枠を取り終えたぶんを書く。
    async fn write_chunk(&mut self, data: &[u8]) -> Result<()> {
        let outcome = tokio::select! {
            biased;
            () = wait_session_end(&mut self.session) => None,
            outcome = self.inner.write_all(data) => Some(outcome),
        };
        match outcome {
            Some(outcome) => outcome.map_err(translate_write_error),
            None => {
                let _ = self.inner.reset(session_gone());
                Err(Error::Closed)
            }
        }
    }

    /// これ以上書かないことを相手に伝える。
    ///
    /// 送信済みデータが届くのを待つわけではない。届いたことまで確かめたい場合は
    /// [`SendStream::wait_stopped`] を使う。
    pub fn finish(&mut self) -> Result<()> {
        self.inner.finish()?;
        Ok(())
    }

    /// 送信を中止する。`error_code` は応用の値で、ワイヤでは §4.4 の範囲へ写す。
    pub fn reset(&mut self, error_code: u32) -> Result<()> {
        self.inner.reset(encode_varint(error_code))?;
        Ok(())
    }

    /// 相手が最後まで読むか、受信を打ち切るまで待つ。
    ///
    /// 読み終えたら [`None`]。打ち切ったら `Some` で、中身は応用の符号
    /// (応用の範囲の外の符号なら [`None`])。
    pub async fn wait_stopped(&mut self) -> Result<Option<Option<u32>>> {
        let stopped = self.inner.stopped().await?;
        Ok(stopped.map(|code| decode_application_code(code.into_inner())))
    }

    /// QUIC のストリーム ID を返す。
    pub fn to_id(&self) -> u64 {
        self.inner.id().into()
    }
}

/// ストリーム受信側。
#[derive(Debug)]
pub struct RecvStream {
    inner: quinn::RecvStream,
    session: SessionWatch,
    /// フロー制御の勘定。弱参照なのは [`SendStream`] と同じ理由。
    core: Weak<SessionCore>,
    /// poll 型で待っているセッションの終わり。
    ended: Option<Waiting>,
    /// 相手が開いたストリームなら、その方向。手放したときに本数の枠を戻す。
    opened_by_peer: Option<StreamDirection>,
    /// 終端 (FIN) まで読んだか。読み切らずに手放したら、窓を見積もりで戻す。
    finished: bool,
}

impl RecvStream {
    /// quinn のストリームを包む。見出しは読み終えていること。
    ///
    /// `opened_by_peer` は相手が開いたストリームの方向。こちらが開いたものは [`None`]。
    pub(crate) const fn new(
        inner: quinn::RecvStream,
        session: SessionWatch,
        core: Weak<SessionCore>,
        opened_by_peer: Option<StreamDirection>,
    ) -> Self {
        Self { inner, session, core, ended: None, opened_by_peer, finished: false }
    }

    /// 読んだ本体を数える。通知した上限を超えていたらセッションを畳む
    /// (draft-ietf-webtrans-http3-16 §5.6.4 の MUST)。
    fn record_received(&self, len: usize) -> Result<()> {
        match self.core.upgrade() {
            Some(core) => core.record_received(len),
            None => Ok(()),
        }
    }

    /// 読めるだけ読む。ストリームが終端していれば [`None`]。
    ///
    /// 相手がリセットしていれば [`Error::Application`] で、符号は応用の値へ
    /// 戻してある。セッションが終わっていれば `WT_SESSION_GONE` で受信を打ち切って
    /// [`Error::Closed`]。以下の読み取りも同じ。
    ///
    /// 相手がセッション全体で許した量を超えて送っていたら、セッションを
    /// `WT_FLOW_CONTROL_ERROR` で畳み、[`Http3ErrorCode::FlowControlError`] を返す。
    ///
    /// [`Http3ErrorCode::FlowControlError`]: crate::domain::errors::Http3ErrorCode::FlowControlError
    pub async fn read(&mut self, destination: &mut [u8]) -> Result<Option<usize>> {
        let outcome = tokio::select! {
            biased;
            () = wait_session_end(&mut self.session) => None,
            outcome = self.inner.read(destination) => Some(outcome),
        };
        let read = self.settle(outcome)?.map_err(translate_read_error)?;
        match read {
            Some(len) => self.record_received(len)?,
            None => self.finished = true,
        }
        Ok(read)
    }

    /// 決まった長さを読み切る。
    pub async fn read_exact(&mut self, destination: &mut [u8]) -> Result<()> {
        let outcome = tokio::select! {
            biased;
            () = wait_session_end(&mut self.session) => None,
            outcome = self.inner.read_exact(destination) => Some(outcome),
        };
        self.settle(outcome)?.map_err(|error| match error {
            quinn::ReadExactError::ReadError(error) => translate_read_error(error),
            other => Error::ReadExact(other),
        })?;
        self.record_received(destination.len())
    }

    /// 終端まで読む。`limit` を超える場合は失敗する。
    ///
    /// 上限は必須。相手が送る量を決めるため、無制限にするとこちらのメモリを
    /// 相手が自由に消費できる。
    pub async fn read_to_end(&mut self, limit: usize) -> Result<Vec<u8>> {
        let outcome = tokio::select! {
            biased;
            () = wait_session_end(&mut self.session) => None,
            outcome = self.inner.read_to_end(limit) => Some(outcome),
        };
        let body = self.settle(outcome)?.map_err(|error| match error {
            quinn::ReadToEndError::Read(error) => translate_read_error(error),
            other => Error::ReadToEnd(other),
        })?;
        self.finished = true;
        self.record_received(body.len())?;
        Ok(body)
    }

    /// 読み取りの結果を受け取る。セッションの終わりに負けていたら受信を打ち切る。
    fn settle<T>(&mut self, outcome: Option<T>) -> Result<T> {
        outcome.ok_or_else(|| {
            let _ = self.inner.stop(session_gone());
            Error::Closed
        })
    }

    /// 受信を打ち切る。`error_code` は応用の値で、ワイヤでは §4.4 の範囲へ写す。
    pub fn stop(&mut self, error_code: u32) -> Result<()> {
        self.inner.stop(encode_varint(error_code))?;
        Ok(())
    }

    /// QUIC のストリーム ID を返す。
    pub fn to_id(&self) -> u64 {
        self.inner.id().into()
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if poll_session_end(&mut this.ended, &this.session, cx).is_ready() {
            let _ = this.inner.reset(session_gone());
            return Poll::Ready(Err(to_io_error(Error::Closed)));
        }
        let allowed = ready!(this.poll_credit(cx, data.len()));
        let written = ready!(Pin::new(&mut this.inner).poll_write(cx, &data[..allowed]))
            .map_err(|error| to_io_error(translate_write_error(error)))?;
        this.reserved = this.reserved.saturating_sub(written);
        Poll::Ready(Ok(written))
    }

    /// quinn は書いた時点で送信に回すので、溜めているものは無い。
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// [`SendStream::finish`] と同じ。届くのを待たない。
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.get_mut().finish().map_err(to_io_error))
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if poll_session_end(&mut this.ended, &this.session, cx).is_ready() {
            let _ = this.inner.stop(session_gone());
            return Poll::Ready(Err(to_io_error(Error::Closed)));
        }
        let before = buf.filled().len();
        let had_room = buf.remaining() > 0;
        ready!(this.inner.poll_read_buf(cx, buf))
            .map_err(|error| to_io_error(translate_read_error(error)))?;
        let len = buf.filled().len() - before;
        // 空きがあるのに 1 バイトも入らなかったのは終端 (quinn の約束)。
        if len == 0 && had_room {
            this.finished = true;
        }
        this.record_received(len).map_err(to_io_error)?;
        Poll::Ready(Ok(()))
    }
}

/// poll 型の読み書きが持ち越す待ち。async 版が `select!` のたびに作るものを、
/// poll の間で握っておくために箱に入れる。
struct Waiting(Pin<Box<dyn Future<Output = ()> + Send + Sync>>);

impl Waiting {
    fn new(future: impl Future<Output = ()> + Send + Sync + 'static) -> Self {
        Self(Box::pin(future))
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.as_mut().poll(cx)
    }
}

impl std::fmt::Debug for Waiting {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Waiting")
    }
}

/// セッションが終わっていれば `Ready`。まだなら終わりを待つ登録をして `Pending`。
///
/// 終わったかを先に同期で確かめる。終わった後は箱の中の待ちを 2 度と poll しない
/// (完了した async ブロックを poll すると panic する)。
fn poll_session_end(
    slot: &mut Option<Waiting>,
    session: &SessionWatch,
    cx: &mut Context<'_>,
) -> Poll<()> {
    if has_session_ended(session) {
        return Poll::Ready(());
    }
    let waiting = slot.get_or_insert_with(|| {
        let mut session = session.clone();
        Waiting::new(async move { wait_session_end(&mut session).await })
    });
    waiting.poll(cx)
}

/// tokio の読み書きの約束に合わせて [`io::Error`] へ包む。中身は [`Error`] のまま。
fn to_io_error(error: Error) -> io::Error {
    let kind = match error {
        Error::Application(_) => io::ErrorKind::ConnectionReset,
        Error::Closed => io::ErrorKind::NotConnected,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
}

impl Drop for SendStream {
    fn drop(&mut self) {
        // 終わったセッションのストリームを、quinn の既定 (暗黙の FIN) で
        // 正常に終わったように見せない。
        if has_session_ended(&self.session) {
            let _ = self.inner.reset(session_gone());
        }
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        // quinn の既定は符号 0 の STOP_SENDING。理由を取り違えさせない。
        if has_session_ended(&self.session) {
            let _ = self.inner.stop(session_gone());
        }
        // 本数の枠と、読まずに終わったぶんの窓を戻す。戻さないと、相手は
        // 開けるはずのストリームも送れるはずのデータも待たされ続ける。
        if let Some(core) = self.core.upgrade() {
            core.release_stream(self.opened_by_peer, !self.finished);
        }
    }
}

/// セッションが終わるまで待つ。生きている間は返らない。
pub(crate) async fn wait_session_end(session: &mut SessionWatch) {
    // 送り口が落ちた (セッションが捨てられた) ときも終わり。
    let _ = session.wait_for(Option::is_some).await;
}

/// セッションが終わっているかを待たずに返す。
fn has_session_ended(session: &SessionWatch) -> bool {
    session.has_changed().is_err() || session.borrow().is_some()
}

/// `WT_SESSION_GONE` を QUIC の可変長整数にする。
pub(crate) fn session_gone() -> quinn::VarInt {
    quinn::VarInt::from_u64(SESSION_GONE_CODE).unwrap_or(quinn::VarInt::MAX)
}

/// 応用の符号を、ワイヤに載せる QUIC の可変長整数にする。
fn encode_varint(code: u32) -> quinn::VarInt {
    // 写した値は最大 0x52e5ac983162 で、可変長整数の上限 (2^62 - 1) に収まる。
    quinn::VarInt::from_u64(encode_application_code(code)).unwrap_or(quinn::VarInt::MAX)
}

/// 相手のリセットを、応用の符号に戻したエラーにする。
fn translate_read_error(error: quinn::ReadError) -> Error {
    match error {
        quinn::ReadError::Reset(code) => Error::Application(decode_application_code(code.into_inner())),
        other => Error::Read(other),
    }
}

/// 相手の受信打ち切りを、応用の符号に戻したエラーにする。
fn translate_write_error(error: quinn::WriteError) -> Error {
    match error {
        quinn::WriteError::Stopped(code) => {
            Error::Application(decode_application_code(code.into_inner()))
        }
        other => Error::Write(other),
    }
}
