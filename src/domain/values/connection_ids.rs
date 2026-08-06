//! コネクション ID (RFC 9000 §5.1)。
//!
//! 長さは 0〜20 バイト。ヒープを使わず固定長配列に格納する。

use crate::domain::errors::CodecError;
use core::fmt;

/// コネクション ID が取りうる最大長。
pub const MAX_LEN: usize = 20;

/// QUIC のコネクション ID。値は `Copy` で 21 バイトに収まる。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ConnectionId {
    bytes: [u8; MAX_LEN],
    len: u8,
}

impl ConnectionId {
    /// 長さ 0 のコネクション ID。
    pub const EMPTY: Self = Self { bytes: [0; MAX_LEN], len: 0 };

    /// バイト列から生成する。21 バイト以上なら [`CodecError::MalformedField`]。
    pub fn try_from_slice(source: &[u8]) -> Result<Self, CodecError> {
        if source.len() > MAX_LEN {
            return Err(CodecError::MalformedField);
        }
        let mut bytes = [0u8; MAX_LEN];
        bytes[..source.len()].copy_from_slice(source);
        Ok(Self { bytes, len: source.len() as u8 })
    }

    /// 内容をバイトスライスとして借用する。
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// バイト長を返す。
    pub const fn measure_len(&self) -> usize {
        self.len as usize
    }

    /// 長さ 0 かどうかを判定する。
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl fmt::Debug for ConnectionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConnectionId(")?;
        for byte in self.as_slice() {
            write!(formatter, "{byte:02x}")?;
        }
        formatter.write_str(")")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borrows_only_the_significant_prefix() {
        let id = ConnectionId::try_from_slice(&[0xde, 0xad, 0xbe, 0xef]).expect("valid length");
        assert_eq!(id.as_slice(), &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(id.measure_len(), 4);
    }

    #[test]
    fn accepts_the_zero_length_form() {
        let id = ConnectionId::try_from_slice(&[]).expect("valid length");
        assert!(id.is_empty());
        assert_eq!(id, ConnectionId::EMPTY);
    }

    #[test]
    fn rejects_ids_longer_than_twenty_bytes() {
        let too_long = [0u8; MAX_LEN + 1];
        assert_eq!(ConnectionId::try_from_slice(&too_long), Err(CodecError::MalformedField));
    }

    #[test]
    fn formats_as_lowercase_hex() {
        let id = ConnectionId::try_from_slice(&[0x08, 0xff]).expect("valid length");
        assert_eq!(format!("{id:?}"), "ConnectionId(08ff)");
    }
}
