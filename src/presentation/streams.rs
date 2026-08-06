//! WebTransport のストリーム。
//!
//! quinn のストリームを包み、見出し (信号値とセッション ID) を書き終えた後の
//! 状態だけを公開する。利用者はアプリケーションデータの読み書きだけを考えればよい。
//!
//! エラーコードは WebTransport のアプリケーション定義値をそのまま渡す。QUIC の
//! 値域 (62 ビット) より狭い `u32` にしているのは、W3C WebTransport の
//! `WebTransportError.streamErrorCode` がその範囲だから。

use crate::domain::errors::Result;

/// ストリーム送信側。
#[derive(Debug)]
pub struct SendStream {
    inner: quinn::SendStream,
}

impl SendStream {
    /// quinn のストリームを包む。見出しは書き終えていること。
    pub(crate) const fn new(inner: quinn::SendStream) -> Self {
        Self { inner }
    }

    /// すべて書き込む。
    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.inner.write_all(data).await?;
        Ok(())
    }

    /// これ以上書かないことを相手に伝える。
    ///
    /// 送信済みデータが届くのを待つわけではない。届いたことまで確かめたい場合は
    /// [`SendStream::wait_stopped`] を使う。
    pub fn finish(&mut self) -> Result<()> {
        self.inner.finish()?;
        Ok(())
    }

    /// 送信を中止する。
    pub fn reset(&mut self, error_code: u32) -> Result<()> {
        self.inner.reset(quinn::VarInt::from_u32(error_code))?;
        Ok(())
    }

    /// 相手が受信を打ち切ったかを待つ。
    pub async fn wait_stopped(&mut self) -> Result<Option<u64>> {
        Ok(self.inner.stopped().await?.map(u64::from))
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
}

impl RecvStream {
    /// quinn のストリームを包む。見出しは読み終えていること。
    pub(crate) const fn new(inner: quinn::RecvStream) -> Self {
        Self { inner }
    }

    /// 読めるだけ読む。ストリームが終端していれば [`None`]。
    pub async fn read(&mut self, destination: &mut [u8]) -> Result<Option<usize>> {
        Ok(self.inner.read(destination).await?)
    }

    /// 決まった長さを読み切る。
    pub async fn read_exact(&mut self, destination: &mut [u8]) -> Result<()> {
        self.inner.read_exact(destination).await?;
        Ok(())
    }

    /// 終端まで読む。`limit` を超える場合は失敗する。
    ///
    /// 上限は必須。相手が送る量を決めるため、無制限にするとこちらのメモリを
    /// 相手が自由に消費できる。
    pub async fn read_to_end(&mut self, limit: usize) -> Result<Vec<u8>> {
        Ok(self.inner.read_to_end(limit).await?)
    }

    /// 受信を打ち切る。
    pub fn stop(&mut self, error_code: u32) -> Result<()> {
        self.inner.stop(quinn::VarInt::from_u32(error_code))?;
        Ok(())
    }

    /// QUIC のストリーム ID を返す。
    pub fn to_id(&self) -> u64 {
        self.inner.id().into()
    }
}
