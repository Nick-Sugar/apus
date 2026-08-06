//! ストリーム ID (RFC 9000 §2.1)。
//!
//! 下位 2 ビットが開始側と方向を符号化する。
//!
//! | 下位 2 ビット | 開始側 | 方向 |
//! |---------------|--------|------|
//! | `0x00` | クライアント | 双方向 |
//! | `0x01` | サーバ | 双方向 |
//! | `0x02` | クライアント | 単方向 |
//! | `0x03` | サーバ | 単方向 |

use crate::domain::errors::CodecError;
use crate::domain::values::var_ints::VarInt;

/// ストリームを開始した側。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum StreamInitiator {
    /// クライアントが開始した。
    Client,
    /// サーバが開始した。
    Server,
}

impl StreamInitiator {
    /// 通信相手側の役割を返す。
    pub const fn to_peer(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

/// ストリームの方向。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum StreamDirection {
    /// 双方向ストリーム。
    Bidirectional,
    /// 単方向ストリーム。開始側からのみ送信できる。
    Unidirectional,
}

/// QUIC のストリーム ID。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct StreamId(VarInt);

impl StreamId {
    /// 生の ID 値から生成する。
    pub const fn try_from_u64(value: u64) -> Result<Self, CodecError> {
        match VarInt::try_from_u64(value) {
            Ok(var_int) => Ok(Self(var_int)),
            Err(error) => Err(error),
        }
    }

    /// 開始側・方向・連番から ID を組み立てる。
    ///
    /// `index` は同じ (開始側, 方向) の組における 0 始まりの通し番号。
    pub const fn try_from_parts(
        initiator: StreamInitiator,
        direction: StreamDirection,
        index: u64,
    ) -> Result<Self, CodecError> {
        let initiator_bit = match initiator {
            StreamInitiator::Client => 0,
            StreamInitiator::Server => 1,
        };
        let direction_bit = match direction {
            StreamDirection::Bidirectional => 0,
            StreamDirection::Unidirectional => 2,
        };
        if index > VarInt::MAX_VALUE >> 2 {
            return Err(CodecError::VarIntOverflow);
        }
        Self::try_from_u64((index << 2) | direction_bit | initiator_bit)
    }

    /// 生の ID 値を返す。
    pub const fn to_u64(self) -> u64 {
        self.0.to_u64()
    }

    /// 可変長整数としての表現を返す。
    pub const fn to_var_int(self) -> VarInt {
        self.0
    }

    /// このストリームを開始した側を判定する。
    pub const fn to_initiator(self) -> StreamInitiator {
        if self.0.to_u64() & 0x01 == 0 {
            StreamInitiator::Client
        } else {
            StreamInitiator::Server
        }
    }

    /// このストリームの方向を判定する。
    pub const fn to_direction(self) -> StreamDirection {
        if self.0.to_u64() & 0x02 == 0 {
            StreamDirection::Bidirectional
        } else {
            StreamDirection::Unidirectional
        }
    }

    /// 同じ (開始側, 方向) の組における 0 始まりの連番を返す。
    pub const fn to_index(self) -> u64 {
        self.0.to_u64() >> 2
    }

    /// 指定した役割から見て送信可能なストリームか判定する。
    ///
    /// 単方向ストリームは開始側だけが送信できる。
    pub const fn allows_sending_by(self, role: StreamInitiator) -> bool {
        match self.to_direction() {
            StreamDirection::Bidirectional => true,
            StreamDirection::Unidirectional => matches_role(self.to_initiator(), role),
        }
    }

    /// 指定した役割から見て受信可能なストリームか判定する。
    pub const fn allows_receiving_by(self, role: StreamInitiator) -> bool {
        match self.to_direction() {
            StreamDirection::Bidirectional => true,
            StreamDirection::Unidirectional => !matches_role(self.to_initiator(), role),
        }
    }
}

/// 2 つの役割が同一か比較する。`StreamInitiator` は `const` 文脈で `==` を使えないため補助する。
const fn matches_role(left: StreamInitiator, right: StreamInitiator) -> bool {
    matches!(
        (left, right),
        (StreamInitiator::Client, StreamInitiator::Client)
            | (StreamInitiator::Server, StreamInitiator::Server)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_the_four_low_bit_patterns() {
        let cases = [
            (0u64, StreamInitiator::Client, StreamDirection::Bidirectional),
            (1, StreamInitiator::Server, StreamDirection::Bidirectional),
            (2, StreamInitiator::Client, StreamDirection::Unidirectional),
            (3, StreamInitiator::Server, StreamDirection::Unidirectional),
        ];
        for (value, initiator, direction) in cases {
            let id = StreamId::try_from_u64(value).expect("in range");
            assert_eq!(id.to_initiator(), initiator, "value={value}");
            assert_eq!(id.to_direction(), direction, "value={value}");
            assert_eq!(id.to_index(), 0);
        }
    }

    #[test]
    fn builds_ids_from_parts() {
        let id = StreamId::try_from_parts(
            StreamInitiator::Server,
            StreamDirection::Unidirectional,
            7,
        )
        .expect("in range");
        assert_eq!(id.to_u64(), (7 << 2) | 0x03);
        assert_eq!(id.to_index(), 7);
    }

    #[test]
    fn restricts_unidirectional_streams_to_their_initiator() {
        let client_uni =
            StreamId::try_from_parts(StreamInitiator::Client, StreamDirection::Unidirectional, 0)
                .expect("in range");
        assert!(client_uni.allows_sending_by(StreamInitiator::Client));
        assert!(!client_uni.allows_sending_by(StreamInitiator::Server));
        assert!(client_uni.allows_receiving_by(StreamInitiator::Server));
        assert!(!client_uni.allows_receiving_by(StreamInitiator::Client));
    }

    #[test]
    fn allows_both_roles_on_bidirectional_streams() {
        let bidi =
            StreamId::try_from_parts(StreamInitiator::Client, StreamDirection::Bidirectional, 3)
                .expect("in range");
        for role in [StreamInitiator::Client, StreamInitiator::Server] {
            assert!(bidi.allows_sending_by(role));
            assert!(bidi.allows_receiving_by(role));
        }
    }

    #[test]
    fn rejects_indexes_that_overflow_the_var_int_range() {
        let result = StreamId::try_from_parts(
            StreamInitiator::Client,
            StreamDirection::Bidirectional,
            u64::MAX,
        );
        assert_eq!(result, Err(CodecError::VarIntOverflow));
    }
}
