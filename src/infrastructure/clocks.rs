//! 時計ポートの実装。
//!
//! `std::time::Instant` は単調増加が保証されるため、システム時刻の巻き戻しに影響されない。

use crate::application::ports::clocks::Clock;
use core::time::Duration;
use std::time::Instant;

/// 生成時点を基準とする単調時計。
#[derive(Clone, Copy, Debug)]
pub struct MonotonicClock {
    origin: Instant,
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::start()
    }
}

impl MonotonicClock {
    /// 現在時刻を基準点として時計を作る。
    pub fn start() -> Self {
        Self { origin: Instant::now() }
    }

    /// 基準点を返す。
    pub const fn to_origin(&self) -> Instant {
        self.origin
    }
}

impl Clock for MonotonicClock {
    fn read_elapsed(&self) -> Duration {
        self.origin.elapsed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_near_zero() {
        let clock = MonotonicClock::start();
        assert!(clock.read_elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn never_moves_backwards() {
        let clock = MonotonicClock::start();
        let mut previous = clock.read_elapsed();
        for _ in 0..1000 {
            let current = clock.read_elapsed();
            assert!(current >= previous);
            previous = current;
        }
    }
}
