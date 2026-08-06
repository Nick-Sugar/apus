//! ソケットポート。
//!
//! QUIC が必要とするのは「UDP データグラムを 1 通送る/受け取る」ことだけ。ポートも
//! その 2 操作に絞る。バッファは呼び出し側が用意し、ライブラリ内では確保しない。

use crate::domain::errors::Result;
use core::time::Duration;
use std::net::SocketAddr;

/// UDP データグラムの送受信能力。
pub trait DatagramSocket {
    /// 1 通のデータグラムを送る。送出したバイト数を返す。
    fn send_to(&self, payload: &[u8], destination: SocketAddr) -> Result<usize>;

    /// 1 通のデータグラムを受け取る。受信バイト数と送信元を返す。
    fn receive_from(&self, destination: &mut [u8]) -> Result<(usize, SocketAddr)>;

    /// 受信のブロック時間上限を設定する。`None` は無制限。
    fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<()>;

    /// 自分がバインドしているアドレスを返す。
    fn read_local_address(&self) -> Result<SocketAddr>;
}
