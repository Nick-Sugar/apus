//! パケット番号 (RFC 9000 §17.1, Appendix A)。
//!
//! ワイヤ上は 1〜4 バイトに切り詰められて送られる。受信側は「直近に確認した番号」を
//! 手がかりに完全な 62 ビット値へ復元する。

use crate::domain::errors::CodecError;

/// パケット番号。値域は 0 〜 2^62 - 1。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct PacketNumber(u64);

impl PacketNumber {
    /// 表現可能な最大値。
    pub const MAX_VALUE: u64 = (1 << 62) - 1;

    /// 最初のパケット番号。
    pub const ZERO: Self = Self(0);

    /// 生の値から生成する。
    pub const fn try_from_u64(value: u64) -> Result<Self, CodecError> {
        if value > Self::MAX_VALUE {
            return Err(CodecError::VarIntOverflow);
        }
        Ok(Self(value))
    }

    /// 生の値を返す。
    pub const fn to_u64(self) -> u64 {
        self.0
    }

    /// 次のパケット番号を返す。上限に達している場合は [`None`]。
    pub const fn try_to_next(self) -> Option<Self> {
        if self.0 >= Self::MAX_VALUE {
            return None;
        }
        Some(Self(self.0 + 1))
    }

    /// 送信時に必要な切り詰めバイト数を求める (RFC 9000 §17.1)。
    ///
    /// `largest_acked` は相手から ACK 済みの最大番号。未 ACK なら [`None`] を渡す。
    /// 未確認区間の 2 倍より大きい範囲を表現できる最小バイト数を選ぶ。
    pub const fn measure_encoded_len(self, largest_acked: Option<Self>) -> usize {
        let range = match largest_acked {
            Some(acked) => (self.0 - acked.0) * 2,
            None => self.0 + 1,
        };
        match range {
            0..=0xff => 1,
            0x100..=0xffff => 2,
            0x1_0000..=0xff_ffff => 3,
            _ => 4,
        }
    }

    /// 送信用に下位バイトだけを取り出す。
    pub const fn truncate_to(self, len: usize) -> u32 {
        let mask: u64 = match len {
            1 => 0xff,
            2 => 0xffff,
            3 => 0xff_ffff,
            _ => 0xffff_ffff,
        };
        (self.0 & mask) as u32
    }

    /// 切り詰められた番号を完全な値へ復元する (RFC 9000 Appendix A.3)。
    ///
    /// `largest_pn` は同じパケット番号空間で最後に「正しく処理できた」最大の番号。
    /// `truncated` は受信した下位ビット、`len` はそのバイト数 (1〜4)。
    pub fn decode_from_truncated(largest_pn: Option<Self>, truncated: u32, len: usize) -> Self {
        let expected = match largest_pn {
            Some(largest) => largest.0 + 1,
            None => 0,
        };
        let window = 1u64 << (len * 8);
        let half_window = window / 2;
        let candidate = (expected & !(window - 1)) | truncated as u64;

        // 期待値に最も近い候補を選ぶ。ラップアラウンドの両側を検討する。
        if candidate + half_window <= expected && candidate + window <= Self::MAX_VALUE {
            return Self(candidate + window);
        }
        if candidate > expected + half_window && candidate >= window {
            return Self(candidate - window);
        }
        Self(candidate.min(Self::MAX_VALUE))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_the_first_packet_in_one_byte() {
        let number = PacketNumber::ZERO;
        assert_eq!(number.measure_encoded_len(None), 1);
    }

    #[test]
    fn grows_the_encoding_with_the_unacknowledged_range() {
        let number = PacketNumber::try_from_u64(0xac5c02).expect("in range");
        let acked = PacketNumber::try_from_u64(0xabe8b3).expect("in range");
        // RFC 9000 §17.1 の例: 範囲 0xabe8b3..0xac5c02 は 2 バイトで表現できる。
        assert_eq!(number.measure_encoded_len(Some(acked)), 2);
    }

    #[test]
    fn recovers_the_full_number_from_the_rfc_example() {
        // RFC 9000 Appendix A.3 の例。
        let largest = PacketNumber::try_from_u64(0xa82f30ea).expect("in range");
        let decoded = PacketNumber::decode_from_truncated(Some(largest), 0x9b32, 2);
        assert_eq!(decoded.to_u64(), 0xa82f9b32);
    }

    #[test]
    fn round_trips_truncation_and_recovery() {
        let largest = PacketNumber::try_from_u64(1000).expect("in range");
        for value in 1001..1200u64 {
            let number = PacketNumber::try_from_u64(value).expect("in range");
            let len = number.measure_encoded_len(Some(largest));
            let truncated = number.truncate_to(len);
            let decoded = PacketNumber::decode_from_truncated(Some(largest), truncated, len);
            assert_eq!(decoded, number, "value={value} len={len}");
        }
    }

    #[test]
    fn decodes_the_first_packet_without_history() {
        let decoded = PacketNumber::decode_from_truncated(None, 0, 1);
        assert_eq!(decoded, PacketNumber::ZERO);
    }

    #[test]
    fn stops_at_the_maximum_value() {
        let last = PacketNumber::try_from_u64(PacketNumber::MAX_VALUE).expect("in range");
        assert_eq!(last.try_to_next(), None);
    }
}
