//! 可変長整数 (RFC 9000 §16)。
//!
//! 先頭バイトの上位 2 ビットが符号長を示す。値域は 62 ビット。

use crate::domain::errors::CodecError;

/// QUIC の可変長整数。値は常に 2^62 未満であることが保証される。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct VarInt(u64);

impl VarInt {
    /// 表現可能な最大値 (2^62 - 1)。
    pub const MAX_VALUE: u64 = (1 << 62) - 1;

    /// 値 0。
    pub const ZERO: Self = Self(0);

    /// 62 ビットに収まる値から生成する。
    pub const fn try_from_u64(value: u64) -> Result<Self, CodecError> {
        if value > Self::MAX_VALUE {
            return Err(CodecError::VarIntOverflow);
        }
        Ok(Self(value))
    }

    /// 32 ビット値から生成する。常に成功するため `const` 文脈で使える。
    pub const fn from_u32(value: u32) -> Self {
        Self(value as u64)
    }

    /// 内包する整数値を取り出す。
    pub const fn to_u64(self) -> u64 {
        self.0
    }

    /// 符号化に必要なバイト数 (1, 2, 4, 8 のいずれか) を求める。
    pub const fn measure_encoded_len(self) -> usize {
        match self.0 {
            0..=63 => 1,
            64..=16383 => 2,
            16384..=1_073_741_823 => 4,
            _ => 8,
        }
    }

    /// 任意の `u64` を符号化した場合のバイト数を求める。範囲外なら [`None`]。
    pub const fn measure_len_of(value: u64) -> Option<usize> {
        match Self::try_from_u64(value) {
            Ok(var_int) => Some(var_int.measure_encoded_len()),
            Err(_) => None,
        }
    }

    /// 加算する。結果が値域を超える場合は飽和させる。
    pub const fn saturating_add(self, other: u64) -> Self {
        let sum = self.0.saturating_add(other);
        if sum > Self::MAX_VALUE {
            return Self(Self::MAX_VALUE);
        }
        Self(sum)
    }
}

impl From<u8> for VarInt {
    fn from(value: u8) -> Self {
        Self(value as u64)
    }
}

impl From<u16> for VarInt {
    fn from(value: u16) -> Self {
        Self(value as u64)
    }
}

impl From<u32> for VarInt {
    fn from(value: u32) -> Self {
        Self(value as u64)
    }
}

impl TryFrom<u64> for VarInt {
    type Error = CodecError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::try_from_u64(value)
    }
}

impl From<VarInt> for u64 {
    fn from(var_int: VarInt) -> Self {
        var_int.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_length_at_each_boundary() {
        // RFC 9000 §16 の 4 段階それぞれの境界値。
        let cases = [
            (0u64, 1usize),
            (63, 1),
            (64, 2),
            (16_383, 2),
            (16_384, 4),
            (1_073_741_823, 4),
            (1_073_741_824, 8),
            (VarInt::MAX_VALUE, 8),
        ];
        for (value, expected) in cases {
            let var_int = VarInt::try_from_u64(value).expect("in range");
            assert_eq!(var_int.measure_encoded_len(), expected, "value={value}");
        }
    }

    #[test]
    fn rejects_values_above_62_bits() {
        assert_eq!(VarInt::try_from_u64(1 << 62), Err(CodecError::VarIntOverflow));
        assert_eq!(VarInt::try_from_u64(u64::MAX), Err(CodecError::VarIntOverflow));
    }

    #[test]
    fn saturates_instead_of_overflowing() {
        let near_max = VarInt::try_from_u64(VarInt::MAX_VALUE - 1).expect("in range");
        assert_eq!(near_max.saturating_add(100).to_u64(), VarInt::MAX_VALUE);
    }
}
