//! 乱数ポートの実装。
//!
//! # 移植性と限界
//!
//! 本クレートは依存クレートを持たず `unsafe` も使わないため、OS の CSPRNG を直接呼ぶ
//! システムコール (Windows の `BCryptGenRandom`、Linux の `getrandom(2)`) を利用できない。
//! そのため次の方針をとる。
//!
//! - Unix 系: `/dev/urandom` を読む。これは OS の CSPRNG そのもので、品質は十分。
//! - それ以外 (Windows を含む): [`std::collections::hash_map::RandomState`] が
//!   OS のエントロピーで初期化される性質を利用して種を集め、ChaCha20 で伸長する。
//!
//! 後者は **フォールバックであり、監査された CSPRNG ではない**。本番環境では
//! [`EntropySource`] を自分で実装し、OS の CSPRNG を直接呼ぶことを強く推奨する。

use crate::application::ports::entropies::EntropySource;
use crate::infrastructure::crypto::stream_ciphers::{self, generate_keystream_block};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};

/// 種を集めるために `RandomState` を作る回数。
const SEED_SAMPLES: usize = 4;

/// システムのエントロピーで初期化する乱数源。
#[derive(Clone, Debug)]
pub struct SystemEntropy {
    key: [u8; stream_ciphers::KEY_LEN],
    nonce: [u8; stream_ciphers::NONCE_LEN],
    counter: u32,
    buffered: [u8; stream_ciphers::BLOCK_LEN],
    consumed: usize,
}

impl SystemEntropy {
    /// OS のエントロピーから初期化する。
    pub fn open() -> Self {
        let mut key = [0u8; stream_ciphers::KEY_LEN];
        if !fill_from_operating_system(&mut key) {
            key = collect_fallback_seed();
        }
        Self {
            key,
            nonce: [0; stream_ciphers::NONCE_LEN],
            counter: 0,
            buffered: [0; stream_ciphers::BLOCK_LEN],
            consumed: stream_ciphers::BLOCK_LEN,
        }
    }

    /// 次のキーストリームブロックを用意する。
    fn refill(&mut self) {
        self.buffered = generate_keystream_block(&self.key, self.counter, &self.nonce);
        self.counter = self.counter.wrapping_add(1);
        self.consumed = 0;
        if self.counter == 0 {
            // カウンタが一周したらノンスを進めて鍵の再利用を避ける。
            self.advance_nonce();
        }
    }

    /// ノンスを 1 つ進める。
    fn advance_nonce(&mut self) {
        for byte in self.nonce.iter_mut() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                return;
            }
        }
    }
}

impl EntropySource for SystemEntropy {
    fn fill_bytes(&mut self, destination: &mut [u8]) {
        let mut written = 0usize;
        while written < destination.len() {
            if self.consumed == stream_ciphers::BLOCK_LEN {
                self.refill();
            }
            let available = stream_ciphers::BLOCK_LEN - self.consumed;
            let taken = available.min(destination.len() - written);
            destination[written..written + taken]
                .copy_from_slice(&self.buffered[self.consumed..self.consumed + taken]);
            self.consumed += taken;
            written += taken;
        }
    }
}

/// OS の乱数デバイスから読む。読めなければ `false` を返す。
#[cfg(unix)]
fn fill_from_operating_system(destination: &mut [u8]) -> bool {
    use std::io::Read;
    let Ok(mut device) = std::fs::File::open("/dev/urandom") else {
        return false;
    };
    device.read_exact(destination).is_ok()
}

/// Unix 以外では乱数デバイスを読まない。
#[cfg(not(unix))]
fn fill_from_operating_system(_destination: &mut [u8]) -> bool {
    false
}

/// `RandomState` と時刻から種を組み立てる。
///
/// `RandomState` は生成のたびに OS のエントロピーから鍵を引くため、複数回サンプルすれば
/// 128 ビット程度の予測不能性が得られる。
fn collect_fallback_seed() -> [u8; stream_ciphers::KEY_LEN] {
    let mut seed = [0u8; stream_ciphers::KEY_LEN];
    for (index, chunk) in seed.chunks_mut(8).enumerate() {
        let sample = sample_random_state(index);
        chunk.copy_from_slice(&sample.to_le_bytes()[..chunk.len()]);
    }
    mix_in_wall_clock(&mut seed);
    seed
}

/// `RandomState` のハッシュ鍵を 1 つ取り出す。
fn sample_random_state(salt: usize) -> u64 {
    let mut hasher = RandomState::new().build_hasher();
    salt.hash(&mut hasher);
    // 同じソルトでも RandomState ごとに鍵が異なるため、値は毎回変わる。
    for _ in 0..SEED_SAMPLES {
        RandomState::new().build_hasher().finish().hash(&mut hasher);
    }
    hasher.finish()
}

/// 実時刻のナノ秒成分を混ぜ込む。
fn mix_in_wall_clock(seed: &mut [u8; stream_ciphers::KEY_LEN]) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or_default();
    for (slot, byte) in seed.iter_mut().zip(now.to_le_bytes().iter().cycle()) {
        *slot ^= byte;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_buffers_of_any_length() {
        let mut source = SystemEntropy::open();
        for len in [0usize, 1, 31, 64, 65, 200] {
            let mut buffer = vec![0u8; len];
            source.fill_bytes(&mut buffer);
            assert_eq!(buffer.len(), len);
        }
    }

    #[test]
    fn produces_different_values_on_successive_reads() {
        let mut source = SystemEntropy::open();
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        source.fill_bytes(&mut first);
        source.fill_bytes(&mut second);
        assert_ne!(first, second);
    }

    #[test]
    fn produces_different_streams_for_different_instances() {
        let mut first_source = SystemEntropy::open();
        let mut second_source = SystemEntropy::open();
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        first_source.fill_bytes(&mut first);
        second_source.fill_bytes(&mut second);
        assert_ne!(first, second);
    }

    #[test]
    fn spreads_bits_across_the_whole_output() {
        // 全ビットが 0 や 1 に偏っていないことだけを確かめる簡易チェック。
        let mut source = SystemEntropy::open();
        let mut buffer = [0u8; 256];
        source.fill_bytes(&mut buffer);
        let ones: u32 = buffer.iter().map(|byte| byte.count_ones()).sum();
        assert!((768..1280).contains(&ones), "ones={ones}");
    }
}
