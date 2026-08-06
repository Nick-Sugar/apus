//! NewReno 輻輳制御 (RFC 9002 §7)。
//!
//! 浮動小数点を避け、整数演算だけで実装する。状態は 40 バイト未満に収まる。

use core::time::Duration;

/// 初期輻輳ウィンドウの上限バイト数 (RFC 9002 §7.2)。
const INITIAL_WINDOW_CEILING: u64 = 14_720;

/// 初期輻輳ウィンドウのデータグラム数。
const INITIAL_WINDOW_DATAGRAMS: u64 = 10;

/// 最小輻輳ウィンドウのデータグラム数 (RFC 9002 §7.2)。
const MINIMUM_WINDOW_DATAGRAMS: u64 = 2;

/// 輻輳イベント時にウィンドウへ掛ける係数の分子と分母 (`kLossReductionFactor` = 0.5)。
const LOSS_REDUCTION_NUMERATOR: u64 = 1;
/// 輻輳イベント時にウィンドウへ掛ける係数の分母。
const LOSS_REDUCTION_DENOMINATOR: u64 = 2;

/// NewReno の輻輳制御器。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CongestionController {
    max_datagram_size: u64,
    window: u64,
    in_flight: u64,
    slow_start_threshold: u64,
    /// 直近の輻輳イベントからの回復期間が終わる時刻 (接続開始からの経過時間)。
    recovery_deadline: Option<Duration>,
    /// 輻輳回避フェーズで積み上げる端数バイト。
    avoidance_remainder: u64,
}

impl CongestionController {
    /// 最大データグラムサイズを指定して生成する。
    pub const fn new(max_datagram_size: u64) -> Self {
        let window = compute_initial_window(max_datagram_size);
        Self {
            max_datagram_size,
            window,
            in_flight: 0,
            slow_start_threshold: u64::MAX,
            recovery_deadline: None,
            avoidance_remainder: 0,
        }
    }

    /// いま追加で送出できるバイト数を返す。
    pub const fn measure_sendable(&self) -> u64 {
        self.window.saturating_sub(self.in_flight)
    }

    /// 現在の輻輳ウィンドウを返す。
    pub const fn to_window(&self) -> u64 {
        self.window
    }

    /// 送出中バイト数を返す。
    pub const fn to_in_flight(&self) -> u64 {
        self.in_flight
    }

    /// パケットを送出したことを記録する。
    pub const fn record_sent(&mut self, bytes: u64) {
        self.in_flight += bytes;
    }

    /// 確認応答を記録し、ウィンドウを広げる。
    ///
    /// `sent_at` は対象パケットの送信時刻。回復期間中に送ったパケットでは拡大しない。
    pub fn record_acknowledged(&mut self, bytes: u64, sent_at: Duration) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
        if self.is_in_recovery(sent_at) {
            return;
        }
        if self.window < self.slow_start_threshold {
            self.window += bytes;
            return;
        }
        self.grow_in_avoidance(bytes);
    }

    /// 輻輳回避フェーズで 1 RTT あたり最大 1 データグラム分だけ広げる。
    fn grow_in_avoidance(&mut self, bytes: u64) {
        self.avoidance_remainder += self.max_datagram_size * bytes;
        let growth = self.avoidance_remainder / self.window;
        if growth == 0 {
            return;
        }
        self.avoidance_remainder -= growth * self.window;
        self.window += growth;
    }

    /// パケット損失を記録する。
    ///
    /// `now` は現在時刻、`sent_at` は失われたパケットの送信時刻。
    pub fn record_lost(&mut self, bytes: u64, sent_at: Duration, now: Duration) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
        if self.is_in_recovery(sent_at) {
            return;
        }
        self.enter_recovery(now);
    }

    /// 輻輳イベントに応じてウィンドウを縮小し、回復期間を開始する。
    fn enter_recovery(&mut self, now: Duration) {
        self.recovery_deadline = Some(now);
        let reduced = self.window * LOSS_REDUCTION_NUMERATOR / LOSS_REDUCTION_DENOMINATOR;
        self.window = reduced.max(self.compute_minimum_window());
        self.slow_start_threshold = self.window;
        self.avoidance_remainder = 0;
    }

    /// 指定した送信時刻のパケットが回復期間中に送られたかを判定する。
    fn is_in_recovery(&self, sent_at: Duration) -> bool {
        match self.recovery_deadline {
            Some(deadline) => sent_at <= deadline,
            None => false,
        }
    }

    /// 経路 MTU 検証の失敗などで持続的輻輳と判断された場合の縮退 (RFC 9002 §7.6)。
    pub fn record_persistent_congestion(&mut self) {
        self.window = self.compute_minimum_window();
        self.recovery_deadline = None;
        self.avoidance_remainder = 0;
    }

    /// 最小輻輳ウィンドウを求める。
    const fn compute_minimum_window(&self) -> u64 {
        MINIMUM_WINDOW_DATAGRAMS * self.max_datagram_size
    }
}

/// 初期輻輳ウィンドウを求める (RFC 9002 §7.2)。
const fn compute_initial_window(max_datagram_size: u64) -> u64 {
    let ten_datagrams = INITIAL_WINDOW_DATAGRAMS * max_datagram_size;
    let two_datagrams = MINIMUM_WINDOW_DATAGRAMS * max_datagram_size;
    let ceiling = if INITIAL_WINDOW_CEILING > two_datagrams {
        INITIAL_WINDOW_CEILING
    } else {
        two_datagrams
    };
    if ten_datagrams < ceiling { ten_datagrams } else { ceiling }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATAGRAM: u64 = 1200;

    #[test]
    fn starts_at_ten_datagrams_when_below_the_ceiling() {
        let controller = CongestionController::new(DATAGRAM);
        assert_eq!(controller.to_window(), 12_000);
    }

    #[test]
    fn caps_the_initial_window_at_the_ceiling() {
        // 10 * 1500 = 15000 > max(14720, 3000) なので上限 14720 が効く。
        let controller = CongestionController::new(1_500);
        assert_eq!(controller.to_window(), INITIAL_WINDOW_CEILING);
    }

    #[test]
    fn raises_the_ceiling_for_jumbo_datagrams() {
        // 2 * 9000 = 18000 > 14720 なので上限そのものが押し上げられる (RFC 9002 §7.2)。
        let controller = CongestionController::new(9_000);
        assert_eq!(controller.to_window(), 18_000);
    }

    #[test]
    fn grows_by_the_acknowledged_bytes_during_slow_start() {
        let mut controller = CongestionController::new(DATAGRAM);
        let start = controller.to_window();
        controller.record_sent(DATAGRAM);
        controller.record_acknowledged(DATAGRAM, Duration::ZERO);
        assert_eq!(controller.to_window(), start + DATAGRAM);
        assert_eq!(controller.to_in_flight(), 0);
    }

    #[test]
    fn halves_the_window_on_loss() {
        let mut controller = CongestionController::new(DATAGRAM);
        controller.record_sent(DATAGRAM);
        controller.record_lost(DATAGRAM, Duration::ZERO, Duration::from_millis(10));
        assert_eq!(controller.to_window(), 6_000);
    }

    #[test]
    fn reduces_the_window_only_once_per_recovery_period() {
        let mut controller = CongestionController::new(DATAGRAM);
        let now = Duration::from_millis(10);
        controller.record_sent(DATAGRAM * 2);
        controller.record_lost(DATAGRAM, Duration::ZERO, now);
        let after_first = controller.to_window();
        controller.record_lost(DATAGRAM, Duration::from_millis(5), Duration::from_millis(20));
        assert_eq!(controller.to_window(), after_first);
    }

    #[test]
    fn never_shrinks_below_two_datagrams() {
        let mut controller = CongestionController::new(DATAGRAM);
        for step in 1..20u64 {
            let now = Duration::from_millis(step * 100);
            controller.record_sent(DATAGRAM);
            controller.record_lost(DATAGRAM, now, now);
        }
        assert_eq!(controller.to_window(), 2 * DATAGRAM);
    }

    #[test]
    fn grows_by_about_one_datagram_per_window_in_avoidance() {
        let mut controller = CongestionController::new(DATAGRAM);
        controller.record_sent(DATAGRAM);
        controller.record_lost(DATAGRAM, Duration::ZERO, Duration::from_millis(1));
        let window = controller.to_window();

        // 回復期間より後に送ったパケットの ACK をウィンドウ 1 個ぶん積み上げる。
        let sent_at = Duration::from_millis(50);
        let mut acknowledged = 0;
        while acknowledged < window {
            controller.record_sent(DATAGRAM);
            controller.record_acknowledged(DATAGRAM, sent_at);
            acknowledged += DATAGRAM;
        }

        // RFC 9002 §7.3.3 の加算増加。1 ラウンド中もウィンドウが広がるため増分は
        // 1 データグラムをわずかに下回る。上振れしないことが要点。
        let growth = controller.to_window() - window;
        assert!(growth <= DATAGRAM, "growth={growth}");
        assert!(growth >= DATAGRAM * 9 / 10, "growth={growth}");
    }
}
