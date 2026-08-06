//! ラウンドトリップ推定と再送タイムアウト (RFC 9002 §5, §6.2)。
//!
//! 浮動小数点を使わず、すべてマイクロ秒の整数演算で行う。

use core::time::Duration;

/// タイマ精度の下限 (RFC 9002 §6.1.2 の `kGranularity`)。
pub const TIMER_GRANULARITY: Duration = Duration::from_millis(1);

/// ハンドシェイク前に用いる初期 RTT (RFC 9002 §6.2.2 の `kInitialRtt`)。
pub const INITIAL_ROUND_TRIP: Duration = Duration::from_millis(333);

/// RTT の平滑化推定器。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RoundTripEstimator {
    latest: Duration,
    smoothed: Duration,
    variation: Duration,
    minimum: Duration,
    has_sample: bool,
}

impl Default for RoundTripEstimator {
    fn default() -> Self {
        Self::new()
    }
}

impl RoundTripEstimator {
    /// 初期状態の推定器を作る。
    pub const fn new() -> Self {
        Self {
            latest: INITIAL_ROUND_TRIP,
            smoothed: INITIAL_ROUND_TRIP,
            variation: Duration::from_micros(INITIAL_ROUND_TRIP.as_micros() as u64 / 2),
            minimum: INITIAL_ROUND_TRIP,
            has_sample: false,
        }
    }

    /// 新しい RTT サンプルを取り込む。
    ///
    /// `ack_delay` は相手が申告した ACK 遅延。最初のサンプルでは無視する。
    pub fn record_sample(&mut self, sample: Duration, ack_delay: Duration) {
        self.latest = sample;
        if !self.has_sample {
            self.adopt_first_sample(sample);
            return;
        }
        self.minimum = self.minimum.min(sample);
        let adjusted = self.subtract_ack_delay(sample, ack_delay);
        self.blend_sample(adjusted);
    }

    /// 最初のサンプルで推定器を初期化する。
    fn adopt_first_sample(&mut self, sample: Duration) {
        self.minimum = sample;
        self.smoothed = sample;
        self.variation = sample / 2;
        self.has_sample = true;
    }

    /// ACK 遅延を差し引く。差し引いた結果が最小 RTT を下回るなら差し引かない。
    fn subtract_ack_delay(&self, sample: Duration, ack_delay: Duration) -> Duration {
        if sample < self.minimum.saturating_add(ack_delay) {
            return sample;
        }
        sample.saturating_sub(ack_delay)
    }

    /// EWMA で平滑値と変動幅を更新する (係数 7/8 と 3/4)。
    fn blend_sample(&mut self, adjusted: Duration) {
        let smoothed = self.smoothed.as_micros() as u64;
        let variation = self.variation.as_micros() as u64;
        let sample = adjusted.as_micros() as u64;
        let difference = smoothed.abs_diff(sample);
        self.variation = Duration::from_micros((variation * 3 + difference) / 4);
        self.smoothed = Duration::from_micros((smoothed * 7 + sample) / 8);
    }

    /// 平滑化された RTT を返す。
    pub const fn to_smoothed(&self) -> Duration {
        self.smoothed
    }

    /// 観測された最小 RTT を返す。
    pub const fn to_minimum(&self) -> Duration {
        self.minimum
    }

    /// 直近のサンプルを返す。
    pub const fn to_latest(&self) -> Duration {
        self.latest
    }

    /// 有効なサンプルを 1 つでも得たかを判定する。
    pub const fn has_sample(&self) -> bool {
        self.has_sample
    }

    /// PTO (Probe Timeout) を計算する (RFC 9002 §6.2.1)。
    ///
    /// `max_ack_delay` はハンドシェイク完了後のみ加算する。`backoff_exponent` は
    /// 連続したタイムアウト回数で、指数的バックオフに使う。
    pub fn compute_probe_timeout(
        &self,
        max_ack_delay: Duration,
        backoff_exponent: u32,
    ) -> Duration {
        let variation_term = (self.variation * 4).max(TIMER_GRANULARITY);
        let base = self.smoothed + variation_term + max_ack_delay;
        base.saturating_mul(1u32 << backoff_exponent.min(16))
    }

    /// 損失判定の閾値を計算する (RFC 9002 §6.1.2)。
    ///
    /// 直近 RTT と平滑 RTT の大きい方の 9/8 倍。下限はタイマ精度。
    pub fn compute_loss_delay(&self) -> Duration {
        let base = self.latest.max(self.smoothed);
        let scaled = Duration::from_micros(base.as_micros() as u64 * 9 / 8);
        scaled.max(TIMER_GRANULARITY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_the_estimator_from_the_first_sample() {
        let mut estimator = RoundTripEstimator::new();
        estimator.record_sample(Duration::from_millis(100), Duration::from_millis(25));
        // 最初のサンプルでは ACK 遅延を差し引かない。
        assert_eq!(estimator.to_smoothed(), Duration::from_millis(100));
        assert_eq!(estimator.to_minimum(), Duration::from_millis(100));
    }

    #[test]
    fn moves_the_smoothed_value_one_eighth_toward_each_sample() {
        let mut estimator = RoundTripEstimator::new();
        estimator.record_sample(Duration::from_millis(80), Duration::ZERO);
        estimator.record_sample(Duration::from_millis(160), Duration::ZERO);
        // (80 * 7 + 160) / 8 = 90 ms
        assert_eq!(estimator.to_smoothed(), Duration::from_millis(90));
    }

    #[test]
    fn keeps_the_lowest_observed_round_trip() {
        let mut estimator = RoundTripEstimator::new();
        estimator.record_sample(Duration::from_millis(120), Duration::ZERO);
        estimator.record_sample(Duration::from_millis(60), Duration::ZERO);
        estimator.record_sample(Duration::from_millis(200), Duration::ZERO);
        assert_eq!(estimator.to_minimum(), Duration::from_millis(60));
    }

    #[test]
    fn declines_to_subtract_an_ack_delay_that_would_undercut_the_minimum() {
        let mut estimator = RoundTripEstimator::new();
        estimator.record_sample(Duration::from_millis(100), Duration::ZERO);
        estimator.record_sample(Duration::from_millis(100), Duration::from_millis(50));
        // 100ms < min(100ms) + 50ms なので差し引かず、平滑値は 100ms のまま。
        assert_eq!(estimator.to_smoothed(), Duration::from_millis(100));
    }

    #[test]
    fn doubles_the_probe_timeout_on_each_backoff_step() {
        let mut estimator = RoundTripEstimator::new();
        estimator.record_sample(Duration::from_millis(100), Duration::ZERO);
        let first = estimator.compute_probe_timeout(Duration::from_millis(25), 0);
        let second = estimator.compute_probe_timeout(Duration::from_millis(25), 1);
        assert_eq!(second, first * 2);
    }

    #[test]
    fn floors_the_loss_delay_at_the_timer_granularity() {
        let mut estimator = RoundTripEstimator::new();
        estimator.record_sample(Duration::from_micros(1), Duration::ZERO);
        assert_eq!(estimator.compute_loss_delay(), TIMER_GRANULARITY);
    }
}
