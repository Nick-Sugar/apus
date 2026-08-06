//! フロー制御ウィンドウ (RFC 9000 §4)。
//!
//! ストリーム単位とコネクション単位で同じ型を使い回す。上限はオフセットの絶対値で表現する。

use crate::domain::errors::{Error, Result, TransportErrorCode};

/// 上限のどこまで使ったら追加クレジットを提案するかの割合の分母。
///
/// 残量がウィンドウの `1 / WINDOW_UPDATE_DIVISOR` を切ったら上限を引き上げる。
const WINDOW_UPDATE_DIVISOR: u64 = 2;

/// 送信側のフロー制御ウィンドウ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SendWindow {
    limit: u64,
    used: u64,
}

impl SendWindow {
    /// 初期上限を指定して生成する。
    pub const fn new(limit: u64) -> Self {
        Self { limit, used: 0 }
    }

    /// いま送信できる残バイト数を返す。
    pub const fn measure_available(&self) -> u64 {
        self.limit.saturating_sub(self.used)
    }

    /// 送信を記録する。上限を超える場合は呼び出し側の実装バグとして拒否する。
    pub fn consume(&mut self, len: u64) -> Result<()> {
        if len > self.measure_available() {
            return Err(Error::Transport(TransportErrorCode::FlowControlError));
        }
        self.used += len;
        Ok(())
    }

    /// 相手から通知された新しい上限を反映する。後退する通知は無視する。
    pub fn raise_limit(&mut self, limit: u64) {
        self.limit = self.limit.max(limit);
    }

    /// 上限に達して送信が止まっているかを判定する。
    pub const fn is_blocked(&self) -> bool {
        self.measure_available() == 0
    }

    /// 現在の上限を返す。DATA_BLOCKED フレームの送出に使う。
    pub const fn to_limit(&self) -> u64 {
        self.limit
    }
}

/// 受信側のフロー制御ウィンドウ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReceiveWindow {
    limit: u64,
    consumed: u64,
    window: u64,
}

impl ReceiveWindow {
    /// 初期上限を指定して生成する。上限はそのままウィンドウ幅になる。
    pub const fn new(limit: u64) -> Self {
        Self { limit, consumed: 0, window: limit }
    }

    /// 受信済みオフセットを `end` まで進める。
    ///
    /// 上限を超えた受信はプロトコル違反 (RFC 9000 §4.1)。
    pub fn consume_to(&mut self, end: u64) -> Result<()> {
        if end > self.limit {
            return Err(Error::Transport(TransportErrorCode::FlowControlError));
        }
        self.consumed = self.consumed.max(end);
        Ok(())
    }

    /// 残量が少なければ新しい上限を返し、内部状態も更新する。
    ///
    /// 戻り値をそのまま MAX_DATA / MAX_STREAM_DATA フレームに載せる。
    pub fn suggest_new_limit(&mut self) -> Option<u64> {
        let remaining = self.limit - self.consumed;
        if remaining > self.window / WINDOW_UPDATE_DIVISOR {
            return None;
        }
        self.limit = self.consumed.saturating_add(self.window);
        Some(self.limit)
    }

    /// 現在の上限を返す。
    pub const fn to_limit(&self) -> u64 {
        self.limit
    }

    /// 受信済みオフセットの最大値を返す。
    pub const fn to_consumed(&self) -> u64 {
        self.consumed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_the_remaining_send_allowance() {
        let mut window = SendWindow::new(100);
        window.consume(40).expect("within limit");
        assert_eq!(window.measure_available(), 60);
        assert!(!window.is_blocked());
    }

    #[test]
    fn refuses_to_exceed_the_send_limit() {
        let mut window = SendWindow::new(10);
        assert_eq!(
            window.consume(11),
            Err(Error::Transport(TransportErrorCode::FlowControlError))
        );
    }

    #[test]
    fn ignores_a_shrinking_limit_update() {
        let mut window = SendWindow::new(100);
        window.raise_limit(50);
        assert_eq!(window.to_limit(), 100);
        window.raise_limit(150);
        assert_eq!(window.to_limit(), 150);
    }

    #[test]
    fn rejects_receipt_beyond_the_advertised_limit() {
        let mut window = ReceiveWindow::new(64);
        assert_eq!(
            window.consume_to(65),
            Err(Error::Transport(TransportErrorCode::FlowControlError))
        );
    }

    #[test]
    fn withholds_credit_until_the_window_is_half_spent() {
        let mut window = ReceiveWindow::new(100);
        window.consume_to(40).expect("within limit");
        assert_eq!(window.suggest_new_limit(), None);
        window.consume_to(60).expect("within limit");
        assert_eq!(window.suggest_new_limit(), Some(160));
    }
}
