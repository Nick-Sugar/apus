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
//! [`application_codes`]: crate::domain::values::application_codes

use crate::domain::entities::sessions::CloseInfo;
use crate::domain::errors::{Error, Result};
use crate::domain::values::application_codes::{
    SESSION_GONE_CODE, decode_application_code, encode_application_code,
};
use crate::domain::values::stream_ids::StreamDirection;
use crate::presentation::sessions::SessionCore;
use std::sync::Weak;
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
}

impl SendStream {
    /// quinn のストリームを包む。見出しは書き終えていること。
    pub(crate) const fn new(
        inner: quinn::SendStream,
        session: SessionWatch,
        core: Weak<SessionCore>,
    ) -> Self {
        Self { inner, session, core }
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
        Self { inner, session, core, opened_by_peer, finished: false }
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
