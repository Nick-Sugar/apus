//! WebTransport セッション単位のフロー制御 (draft-ietf-webtrans-http3-16 §5)。
//!
//! QUIC が接続とストリームの窓を持つのに加えて、セッションごとに 2 つの上限を置く。
//!
//! - **ストリーム数** (§5.3)。方向ごとに、相手が開いてよい累計本数。CONNECT
//!   ストリームは数えない。
//! - **データ量** (§5.4)。全ストリームの本体 (Stream Body) の合計バイト数。見出し
//!   (信号値・ストリーム型・セッション ID) と CONNECT ストリームのカプセルは数えない。
//!
//! ここは数えるだけで、quinn も CONNECT ストリームも知らない。上限を広げる
//! カプセルを「いつ・いくつで」出すかもここで決め、書くのは呼び出し側。
//!
//! # 有効になる条件
//!
//! 両端がそれぞれ `SETTINGS_WT_INITIAL_*` のどれかを 0 以外で送ったときだけ (§5.1)。
//! 片方でも送らなければ無効で、無効のあいだはどの操作も素通しになり、相手の
//! フロー制御カプセルも無視する (同節の MUST)。

use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::domain::values::stream_ids::StreamDirection;

/// `Maximum Streams` が取りうる最大値 (§5.6.2、§5.6.3)。
///
/// 同節: "This value cannot exceed 2^60, as it is not possible to encode stream IDs
/// larger than 2^62-1."
pub const MAX_STREAM_COUNT: u64 = 1 << 60;

/// 可変長整数で書ける最大値 (RFC 9000 §16)。`Maximum Data` はこれを超えて書けない。
const MAX_VAR_INT: u64 = (1 << 62) - 1;

/// SETTINGS で通知する初期上限 (§5.5)。どれも既定は 0。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct FlowLimits {
    /// `SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI`。
    pub max_streams_bidi: u64,
    /// `SETTINGS_WT_INITIAL_MAX_STREAMS_UNI`。
    pub max_streams_uni: u64,
    /// `SETTINGS_WT_INITIAL_MAX_DATA`。
    pub max_data: u64,
}

impl FlowLimits {
    /// フロー制御を使う意思表示になっているかを判定する (§5.1)。
    ///
    /// どれか 1 つでも 0 以外なら意思表示。全部 0 (= 送っていないのと同じ) なら違う。
    pub const fn declares_flow_control(&self) -> bool {
        self.max_streams_bidi != 0 || self.max_streams_uni != 0 || self.max_data != 0
    }

    /// 方向ごとの本数を返す。
    const fn to_max_streams(self, direction: StreamDirection) -> u64 {
        match direction {
            StreamDirection::Bidirectional => self.max_streams_bidi,
            StreamDirection::Unidirectional => self.max_streams_uni,
        }
    }
}

/// 相手に送るべき上限の更新 (§5.6.2、§5.6.4)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FlowUpdate {
    /// `WT_MAX_DATA`。
    MaxData(u64),
    /// `WT_MAX_STREAMS`。
    MaxStreams(StreamDirection, u64),
}

/// 方向ごとの値の組。添字は [`index_of`]。
type PerDirection = [u64; 2];

/// 方向を配列の添字にする。
const fn index_of(direction: StreamDirection) -> usize {
    match direction {
        StreamDirection::Bidirectional => 0,
        StreamDirection::Unidirectional => 1,
    }
}

/// 1 セッションぶんのフロー制御の勘定。
///
/// 受け取る側 (相手に許している量) と送る側 (相手に許されている量) を持つ。
#[derive(Clone, Debug)]
pub struct FlowControl {
    enabled: bool,
    /// 相手に許す窓の幅。上限を広げるときは「使い終えた量 + この幅」にする。
    windows: FlowLimits,

    // --- 受け取る側 ---
    /// 相手に通知済みのデータ量の上限。
    data_limit: u64,
    /// 実際に読んだ本体のバイト数。上限との突き合わせに使う。
    data_received: u64,
    /// 窓を戻してよいバイト数。読んだ量に、読まずに終わったストリームの見積もりを足す。
    data_released: u64,
    /// 相手に通知済みのストリーム本数の上限。
    stream_limits: PerDirection,
    /// 相手が開いて、こちらが受け取ったストリームの累計。
    streams_accepted: PerDirection,
    /// 受け取ったストリームのうち、使い終えた累計。
    streams_closed: PerDirection,

    // --- 送る側 ---
    /// 相手から許されているデータ量の上限。
    peer_data_limit: u64,
    /// 送った本体のバイト数 (送る前に予約したぶん)。
    data_sent: u64,
    /// 相手から許されているストリーム本数の上限。
    peer_stream_limits: PerDirection,
    /// こちらが開いたストリームの累計。
    streams_opened: PerDirection,
}

impl FlowControl {
    /// 両端の SETTINGS から組み立てる。
    ///
    /// `local` は自分が通知した初期値 (= 相手に許す窓)、`peer` は相手が通知した
    /// 初期値 (= こちらに許された量)。両方が意思表示していれば有効 (§5.1)。
    pub const fn negotiate(local: FlowLimits, peer: FlowLimits) -> Self {
        let enabled = local.declares_flow_control() && peer.declares_flow_control();
        Self {
            enabled,
            windows: local,
            data_limit: local.max_data,
            data_received: 0,
            data_released: 0,
            stream_limits: [local.max_streams_bidi, local.max_streams_uni],
            streams_accepted: [0, 0],
            streams_closed: [0, 0],
            peer_data_limit: peer.max_data,
            data_sent: 0,
            peer_stream_limits: [peer.max_streams_bidi, peer.max_streams_uni],
            streams_opened: [0, 0],
        }
    }

    /// フロー制御が有効かを返す。
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    // --- 受け取る側 ---

    /// 本体を `len` バイト読んだことを記録する。
    ///
    /// 通知した上限を超えていれば `WT_FLOW_CONTROL_ERROR` (§5.6.4 の MUST)。上限は
    /// 増える一方なので、読んだ時点の上限と比べれば、送られた時点の上限と比べるより
    /// 緩くなることはあっても、正当な相手を誤って咎めることはない。
    pub fn record_received(&mut self, len: u64) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        self.data_received = self.data_received.saturating_add(len);
        self.data_released = self.data_released.saturating_add(len);
        if self.data_received > self.data_limit {
            return Err(Error::Http3(Http3ErrorCode::FlowControlError));
        }
        Ok(())
    }

    /// 読み切らずに終わったストリームのぶん、窓を `bound` バイト戻す。
    ///
    /// リセットされたストリームの最終サイズは相手の勘定に入る (§5.4) が、quinn は
    /// それを公開しない。戻さないと相手の窓だけが減り続け、やがて送れなくなる。
    /// 戻しすぎは仕様違反にならない (上限を広げるのは受け手の自由) ので、
    /// 上から見積もった量を戻す。
    pub fn release_unread(&mut self, bound: u64) {
        if self.enabled {
            self.data_released = self.data_released.saturating_add(bound);
        }
    }

    /// 相手が開いたストリームを 1 本受け取ったことを記録する。
    ///
    /// 通知した本数を超えていれば `WT_FLOW_CONTROL_ERROR` (§5.6.2 の MUST)。
    pub fn record_stream_accepted(&mut self, direction: StreamDirection) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let index = index_of(direction);
        self.streams_accepted[index] += 1;
        if self.streams_accepted[index] > self.stream_limits[index] {
            return Err(Error::Http3(Http3ErrorCode::FlowControlError));
        }
        Ok(())
    }

    /// 相手が開いたストリームを 1 本使い終えたことを記録する。
    pub fn record_stream_closed(&mut self, direction: StreamDirection) {
        if self.enabled {
            self.streams_closed[index_of(direction)] += 1;
        }
    }

    /// 相手に送るべき更新があるかを返す。
    pub fn has_update_due(&self) -> bool {
        self.enabled
            && (self.propose_data_limit().is_some()
                || self.propose_stream_limit(StreamDirection::Bidirectional).is_some()
                || self.propose_stream_limit(StreamDirection::Unidirectional).is_some())
    }

    /// 送るべき更新を 1 つ取り出し、通知したものとして記録する。
    ///
    /// **取り出したら必ず書くこと。** 書かずに捨てると、こちらは広げたつもりで
    /// 相手は知らない。逆に、取り出す順に書けば値は必ず増える — 相手は増えない
    /// 更新を受け取ったら `WT_FLOW_CONTROL_ERROR` でセッションを閉じる (§5.6.2、
    /// §5.6.4)。決定と書き込みは同じ錠の中で行うこと。
    pub fn take_update(&mut self) -> Option<FlowUpdate> {
        if !self.enabled {
            return None;
        }
        if let Some(limit) = self.propose_data_limit() {
            self.data_limit = limit;
            return Some(FlowUpdate::MaxData(limit));
        }
        for direction in [StreamDirection::Bidirectional, StreamDirection::Unidirectional] {
            if let Some(limit) = self.propose_stream_limit(direction) {
                self.stream_limits[index_of(direction)] = limit;
                return Some(FlowUpdate::MaxStreams(direction, limit));
            }
        }
        None
    }

    /// データ量の上限を広げるべきなら、新しい上限を返す。
    ///
    /// 窓の半分以上を使い終えたら広げる。1 バイトごとに送ると CONNECT ストリームが
    /// 更新で埋まり、窓を使い切るまで待つと相手は 1 往復ぶん止まる (§5.6 は後者を
    /// 避けるよう求める)。QUIC の実装が MAX_DATA を出す目安と同じ考え方。
    fn propose_data_limit(&self) -> Option<u64> {
        propose_raise(self.data_limit, self.data_released, self.windows.max_data, MAX_VAR_INT)
    }

    /// ストリーム本数の上限を広げるべきなら、新しい上限を返す。
    fn propose_stream_limit(&self, direction: StreamDirection) -> Option<u64> {
        let index = index_of(direction);
        propose_raise(
            self.stream_limits[index],
            self.streams_closed[index],
            self.windows.to_max_streams(direction),
            MAX_STREAM_COUNT,
        )
    }

    // --- 相手からの通知 ---

    /// `WT_MAX_DATA` を受け取る。
    ///
    /// 増えていなければ `WT_FLOW_CONTROL_ERROR` (§5.6.4 の MUST)。比べる相手には
    /// SETTINGS の初期値も含める — 同 §5.5.3 は、初期値を「WT_MAX_DATA で伝える
    /// 値の初期値」と位置づけている。
    pub fn record_peer_max_data(&mut self, maximum: u64) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if maximum <= self.peer_data_limit {
            return Err(Error::Http3(Http3ErrorCode::FlowControlError));
        }
        self.peer_data_limit = maximum;
        Ok(())
    }

    /// `WT_MAX_STREAMS` を受け取る。
    ///
    /// 2^60 を超えるか、増えていなければ `WT_FLOW_CONTROL_ERROR` (§5.6.2 の MUST)。
    pub fn record_peer_max_streams(
        &mut self,
        direction: StreamDirection,
        maximum: u64,
    ) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        verify_stream_count(maximum)?;
        let index = index_of(direction);
        if maximum <= self.peer_stream_limits[index] {
            return Err(Error::Http3(Http3ErrorCode::FlowControlError));
        }
        self.peer_stream_limits[index] = maximum;
        Ok(())
    }

    /// `WT_STREAMS_BLOCKED` を受け取る。
    ///
    /// 中身は使わないが、2^60 を超える値は `WT_FLOW_CONTROL_ERROR` (§5.6.3 の MUST)。
    pub fn record_peer_streams_blocked(&self, maximum: u64) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        verify_stream_count(maximum)
    }

    // --- 送る側 ---

    /// 本体を最大 `wanted` バイト送る枠を取る。取れたバイト数を返す。0 なら待つこと。
    pub fn reserve_data(&mut self, wanted: u64) -> u64 {
        if !self.enabled {
            return wanted;
        }
        let granted = self.peer_data_limit.saturating_sub(self.data_sent).min(wanted);
        self.data_sent += granted;
        granted
    }

    /// ストリームを 1 本開く枠を取る。取れなければ [`false`] で、待つこと。
    ///
    /// 「通知された本数より多く開いてはならない」(§5.6.2 の MUST)。
    pub fn reserve_stream(&mut self, direction: StreamDirection) -> bool {
        if !self.enabled {
            return true;
        }
        let index = index_of(direction);
        if self.streams_opened[index] >= self.peer_stream_limits[index] {
            return false;
        }
        self.streams_opened[index] += 1;
        true
    }
}

/// `used + window` が今の上限を窓の半分以上超えるなら、それを新しい上限として返す。
///
/// 窓が 1 のときも 1 本ずつ広げられるよう、間隔は最低 1 にする。
fn propose_raise(limit: u64, used: u64, window: u64, ceiling: u64) -> Option<u64> {
    let proposed = used.saturating_add(window).min(ceiling);
    let step = (window / 2).max(1);
    (proposed >= limit.saturating_add(step)).then_some(proposed)
}

/// ストリーム本数として書ける値かを確かめる。
fn verify_stream_count(maximum: u64) -> Result<()> {
    if maximum > MAX_STREAM_COUNT {
        return Err(Error::Http3(Http3ErrorCode::FlowControlError));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: FlowLimits = FlowLimits { max_streams_bidi: 4, max_streams_uni: 2, max_data: 100 };
    const PEER: FlowLimits = FlowLimits { max_streams_bidi: 1, max_streams_uni: 1, max_data: 10 };

    fn negotiate() -> FlowControl {
        FlowControl::negotiate(LOCAL, PEER)
    }

    fn assert_flow_control_error(result: &Result<()>) {
        assert!(
            matches!(result, Err(Error::Http3(Http3ErrorCode::FlowControlError))),
            "expected WT_FLOW_CONTROL_ERROR, got {result:?}"
        );
    }

    #[test]
    fn pins_the_largest_stream_count_the_draft_allows() {
        // §5.6.2: "This value cannot exceed 2^60"。
        assert_eq!(MAX_STREAM_COUNT, 1_152_921_504_606_846_976);
    }

    #[test]
    fn enables_only_when_both_ends_declare_it() {
        // §5.1: 両端がそれぞれ 0 以外を 1 つ以上送ったときだけ。
        assert!(negotiate().is_enabled());
        assert!(!FlowControl::negotiate(LOCAL, FlowLimits::default()).is_enabled());
        assert!(!FlowControl::negotiate(FlowLimits::default(), PEER).is_enabled());
        let data_only = FlowLimits { max_data: 1, ..FlowLimits::default() };
        assert!(FlowControl::negotiate(data_only, data_only).is_enabled());
    }

    #[test]
    fn lets_everything_through_when_disabled() {
        // 無効なら §5 の上限はどれも掛からず、相手のカプセルは無視する (§5.1 の MUST)。
        let mut flow = FlowControl::negotiate(LOCAL, FlowLimits::default());
        assert!(flow.record_received(u64::MAX).is_ok());
        for _ in 0..10 {
            assert!(flow.record_stream_accepted(StreamDirection::Unidirectional).is_ok());
            assert!(flow.reserve_stream(StreamDirection::Bidirectional));
        }
        assert_eq!(flow.reserve_data(1 << 40), 1 << 40);
        assert!(flow.record_peer_max_data(0).is_ok());
        assert!(flow.record_peer_max_streams(StreamDirection::Bidirectional, u64::MAX).is_ok());
        assert!(flow.record_peer_streams_blocked(u64::MAX).is_ok());
        assert_eq!(flow.take_update(), None);
    }

    #[test]
    fn closes_the_session_on_data_beyond_the_advertised_limit() {
        let mut flow = negotiate();
        flow.record_received(100).expect("exactly the limit is allowed");
        assert_flow_control_error(&flow.record_received(1));
    }

    #[test]
    fn closes_the_session_on_streams_beyond_the_advertised_limit() {
        let mut flow = negotiate();
        for _ in 0..2 {
            flow.record_stream_accepted(StreamDirection::Unidirectional).expect("within the limit");
        }
        assert_flow_control_error(&flow.record_stream_accepted(StreamDirection::Unidirectional));
        // 方向ごとに別の枠。
        flow.record_stream_accepted(StreamDirection::Bidirectional).expect("separate limit");
    }

    #[test]
    fn closes_the_session_on_a_maximum_that_does_not_increase() {
        // §5.6.2、§5.6.4。初期値と同じ値も「増えていない」。
        let mut flow = negotiate();
        assert_flow_control_error(&flow.record_peer_max_data(10));
        flow.record_peer_max_data(11).expect("increases");
        assert_flow_control_error(&flow.record_peer_max_data(5));

        assert_flow_control_error(&flow.record_peer_max_streams(StreamDirection::Unidirectional, 1));
        flow.record_peer_max_streams(StreamDirection::Unidirectional, 2).expect("increases");
    }

    #[test]
    fn closes_the_session_on_a_stream_count_beyond_two_to_the_sixtieth() {
        let mut flow = negotiate();
        assert_flow_control_error(
            &flow.record_peer_max_streams(StreamDirection::Bidirectional, MAX_STREAM_COUNT + 1),
        );
        assert_flow_control_error(&flow.record_peer_streams_blocked(MAX_STREAM_COUNT + 1));
        flow.record_peer_streams_blocked(MAX_STREAM_COUNT).expect("exactly 2^60 is allowed");
        flow.record_peer_max_streams(StreamDirection::Bidirectional, MAX_STREAM_COUNT)
            .expect("exactly 2^60 is allowed");
    }

    #[test]
    fn grants_no_more_than_the_peer_allowed() {
        let mut flow = negotiate();
        assert_eq!(flow.reserve_data(6), 6);
        assert_eq!(flow.reserve_data(6), 4);
        assert_eq!(flow.reserve_data(6), 0);
        flow.record_peer_max_data(13).expect("increases");
        assert_eq!(flow.reserve_data(6), 3);

        assert!(flow.reserve_stream(StreamDirection::Bidirectional));
        assert!(!flow.reserve_stream(StreamDirection::Bidirectional));
        flow.record_peer_max_streams(StreamDirection::Bidirectional, 2).expect("increases");
        assert!(flow.reserve_stream(StreamDirection::Bidirectional));
    }

    #[test]
    fn raises_the_data_limit_once_half_the_window_is_used() {
        let mut flow = negotiate();
        flow.record_received(49).expect("within the limit");
        assert!(!flow.has_update_due());
        flow.record_received(1).expect("within the limit");
        assert!(flow.has_update_due());
        assert_eq!(flow.take_update(), Some(FlowUpdate::MaxData(150)));
        assert_eq!(flow.take_update(), None);
        // 新しい上限まで受けられる。
        flow.record_received(100).expect("within the raised limit");
    }

    #[test]
    fn raises_the_stream_limit_as_streams_close() {
        let mut flow = negotiate();
        flow.record_stream_accepted(StreamDirection::Bidirectional).expect("within the limit");
        flow.record_stream_closed(StreamDirection::Bidirectional);
        assert_eq!(flow.take_update(), None, "one of four is below half the window");
        flow.record_stream_accepted(StreamDirection::Bidirectional).expect("within the limit");
        flow.record_stream_closed(StreamDirection::Bidirectional);
        assert_eq!(
            flow.take_update(),
            Some(FlowUpdate::MaxStreams(StreamDirection::Bidirectional, 6))
        );
        // 窓が 2 の単方向も 1 本ごとに広がる。
        flow.record_stream_accepted(StreamDirection::Unidirectional).expect("within the limit");
        flow.record_stream_closed(StreamDirection::Unidirectional);
        assert_eq!(
            flow.take_update(),
            Some(FlowUpdate::MaxStreams(StreamDirection::Unidirectional, 3))
        );
    }

    #[test]
    fn returns_the_credit_of_a_stream_that_ended_unread() {
        // 読まずに終わったぶんを戻さないと、相手の窓だけが減り続ける。
        let mut flow = negotiate();
        flow.release_unread(60);
        assert_eq!(flow.take_update(), Some(FlowUpdate::MaxData(160)));
    }

    #[test]
    fn never_proposes_a_stream_count_beyond_two_to_the_sixtieth() {
        assert_eq!(propose_raise(MAX_STREAM_COUNT, MAX_STREAM_COUNT, 64, MAX_STREAM_COUNT), None);
        assert_eq!(propose_raise(10, u64::MAX, 64, MAX_STREAM_COUNT), Some(MAX_STREAM_COUNT));
    }
}
