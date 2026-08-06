//! ストリームの台帳。
//!
//! ハッシュマップではなくストリーム ID で昇順に並べた `Vec` を使う。WebTransport の
//! 典型的な同時ストリーム数は数十本以下で、この規模では連続領域の二分探索の方が
//! メモリ使用量もキャッシュ効率も有利になる。

use crate::domain::entities::streams::Stream;
use crate::domain::errors::{Error, Result, TransportErrorCode};
use crate::domain::values::stream_ids::StreamId;

/// ストリーム ID 昇順に並んだストリーム集合。
#[derive(Clone, Debug, Default)]
pub struct StreamRegistry {
    entries: Vec<Stream>,
}

impl StreamRegistry {
    /// 空の台帳を作る。
    pub const fn new() -> Self {
        Self { entries: Vec::new() }
    }

    /// あらかじめ容量を確保した台帳を作る。
    pub fn with_capacity(capacity: usize) -> Self {
        Self { entries: Vec::with_capacity(capacity) }
    }

    /// 登録されているストリーム数を返す。
    pub fn count(&self) -> usize {
        self.entries.len()
    }

    /// ストリームを登録する。同じ ID が既にあれば [`TransportErrorCode::StreamStateError`]。
    pub fn insert(&mut self, stream: Stream) -> Result<()> {
        match self.locate(stream.to_id()) {
            Ok(_) => Err(Error::Transport(TransportErrorCode::StreamStateError)),
            Err(position) => {
                self.entries.insert(position, stream);
                Ok(())
            }
        }
    }

    /// ID からストリームを参照する。
    pub fn find(&self, id: StreamId) -> Option<&Stream> {
        self.locate(id).ok().map(|position| &self.entries[position])
    }

    /// ID からストリームを可変参照する。
    pub fn find_mut(&mut self, id: StreamId) -> Option<&mut Stream> {
        self.locate(id).ok().map(|position| &mut self.entries[position])
    }

    /// ID のストリームを取り除く。
    pub fn remove(&mut self, id: StreamId) -> Option<Stream> {
        self.locate(id).ok().map(|position| self.entries.remove(position))
    }

    /// 送受信ともに終端したストリームを取り除き、削除件数を返す。
    pub fn retain_active(&mut self) -> usize {
        let before = self.entries.len();
        self.entries.retain(|stream| !stream.is_finished());
        before - self.entries.len()
    }

    /// すべてのストリームを ID 昇順で走査する。
    pub fn iterate(&self) -> impl Iterator<Item = &Stream> {
        self.entries.iter()
    }

    /// すべてのストリームを ID 昇順で可変走査する。
    pub fn iterate_mut(&mut self) -> impl Iterator<Item = &mut Stream> {
        self.entries.iter_mut()
    }

    /// ID の格納位置を二分探索する。存在すれば `Ok(index)`、無ければ挿入位置を `Err` で返す。
    fn locate(&self, id: StreamId) -> core::result::Result<usize, usize> {
        self.entries.binary_search_by(|stream| stream.to_id().cmp(&id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::values::stream_ids::StreamInitiator;

    fn make_stream(value: u64) -> Stream {
        let id = StreamId::try_from_u64(value).expect("in range");
        Stream::open(id, StreamInitiator::Client, 1024, 1024)
    }

    #[test]
    fn keeps_entries_sorted_regardless_of_insertion_order() {
        let mut registry = StreamRegistry::new();
        for value in [8u64, 0, 4, 12] {
            registry.insert(make_stream(value)).expect("new id");
        }
        let ids: Vec<u64> = registry.iterate().map(|stream| stream.to_id().to_u64()).collect();
        assert_eq!(ids, vec![0, 4, 8, 12]);
    }

    #[test]
    fn finds_a_registered_stream_by_id() {
        let mut registry = StreamRegistry::new();
        registry.insert(make_stream(4)).expect("new id");
        let id = StreamId::try_from_u64(4).expect("in range");
        assert!(registry.find(id).is_some());
        assert!(registry.find(StreamId::try_from_u64(8).expect("in range")).is_none());
    }

    #[test]
    fn rejects_a_duplicate_registration() {
        let mut registry = StreamRegistry::new();
        registry.insert(make_stream(4)).expect("new id");
        assert_eq!(
            registry.insert(make_stream(4)),
            Err(Error::Transport(TransportErrorCode::StreamStateError))
        );
    }

    #[test]
    fn drops_streams_that_reached_both_terminal_states() {
        let mut registry = StreamRegistry::new();
        registry.insert(make_stream(0)).expect("new id");
        registry.insert(make_stream(4)).expect("new id");

        let id = StreamId::try_from_u64(0).expect("in range");
        let stream = registry.find_mut(id).expect("registered");
        stream.record_sent(4, true).expect("within window");
        stream.record_send_acknowledged().expect("data sent");
        stream.record_received(0, 4, true).expect("within window");
        stream.record_read_completed().expect("data received");

        assert_eq!(registry.retain_active(), 1);
        assert_eq!(registry.count(), 1);
    }
}
