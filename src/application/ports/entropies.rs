//! 乱数ポート。
//!
//! コネクション ID、パケット番号の初期値、TLS の鍵素材に使う。品質要件が高いため
//! 本番実装は OS の CSPRNG を用いること (`infrastructure::entropies`)。

/// 暗号論的に安全な乱数を供給する。
pub trait EntropySource {
    /// バッファ全体をランダムなバイトで満たす。
    fn fill_bytes(&mut self, destination: &mut [u8]);

    /// 乱数の `u64` を 1 つ取り出す。
    fn read_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }
}

/// テスト用の決定的な擬似乱数源。暗号用途には使わないこと。
#[derive(Clone, Copy, Debug)]
pub struct SeededEntropy {
    state: u64,
}

impl SeededEntropy {
    /// 種を指定して生成する。種が 0 の場合は既定値に置き換える。
    pub const fn new(seed: u64) -> Self {
        Self { state: if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed } }
    }

    /// xorshift64* で次の状態へ進める。
    const fn step(&mut self) -> u64 {
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        self.state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

impl EntropySource for SeededEntropy {
    fn fill_bytes(&mut self, destination: &mut [u8]) {
        for chunk in destination.chunks_mut(8) {
            let word = self.step().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_buffers_of_any_length() {
        let mut source = SeededEntropy::new(7);
        for len in [0usize, 1, 7, 8, 9, 33] {
            let mut buffer = vec![0u8; len];
            source.fill_bytes(&mut buffer);
            assert_eq!(buffer.len(), len);
        }
    }

    #[test]
    fn reproduces_the_same_stream_for_the_same_seed() {
        let mut first = SeededEntropy::new(42);
        let mut second = SeededEntropy::new(42);
        let mut left = [0u8; 32];
        let mut right = [0u8; 32];
        first.fill_bytes(&mut left);
        second.fill_bytes(&mut right);
        assert_eq!(left, right);
    }

    #[test]
    fn diverges_for_different_seeds() {
        let mut first = SeededEntropy::new(1);
        let mut second = SeededEntropy::new(2);
        assert_ne!(first.read_u64(), second.read_u64());
    }
}
