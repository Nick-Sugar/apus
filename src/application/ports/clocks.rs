//! 時計ポート。
//!
//! ドメインは絶対時刻を知らない。基準時点からの経過時間だけを扱うことで、テストで
//! 時間を自由に進められるようにする。

use core::time::Duration;

/// 単調増加する経過時間を提供する。
pub trait Clock {
    /// 基準時点からの経過時間を返す。呼び出しごとに後退してはならない。
    fn read_elapsed(&self) -> Duration;
}

/// テスト用の手動時計。
#[derive(Clone, Copy, Debug, Default)]
pub struct ManualClock {
    elapsed: Duration,
}

impl ManualClock {
    /// 経過時間 0 の時計を作る。
    pub const fn new() -> Self {
        Self { elapsed: Duration::ZERO }
    }

    /// 時間を進める。
    pub const fn advance(&mut self, step: Duration) {
        self.elapsed = self.elapsed.saturating_add(step);
    }
}

impl Clock for ManualClock {
    fn read_elapsed(&self) -> Duration {
        self.elapsed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advances_only_when_told_to() {
        let mut clock = ManualClock::new();
        assert_eq!(clock.read_elapsed(), Duration::ZERO);
        clock.advance(Duration::from_millis(40));
        clock.advance(Duration::from_millis(60));
        assert_eq!(clock.read_elapsed(), Duration::from_millis(100));
    }
}
