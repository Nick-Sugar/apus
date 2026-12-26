//! 配信 1 本の状態。セッションを知らないので、ソケットなしで試験できる。
//!
//! 映像は「区切り」(キーフレームから次のキーフレームの手前まで) を単位に持つ。
//! 受け取ったフレームは 1 度だけ確保し、視聴者の数によらず [`Arc`] を配る。

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::sync::{broadcast, oneshot, watch};

/// 1 つの区切りに溜める上限。途中から来た視聴者へ頭から渡すために溜める。
/// キーフレームを出さない配信に、いくらでもメモリを使わせない。
pub const MAX_GROUP_BYTES: usize = 16 * 1024 * 1024;

/// 視聴者 1 人あたりの音声の溜め。20 ms のパケットで約 1.3 秒ぶん。
const AUDIO_BACKLOG: usize = 64;

pub type Payload = Arc<[u8]>;

#[derive(Default)]
pub struct GroupState {
    pub frames: Vec<Payload>,
    bytes: usize,
    pub finished: bool,
}

pub struct Group {
    pub sequence: u64,
    pub state: watch::Sender<GroupState>,
}

/// 区切りの書き手。落ちれば終わりの印が付くので、失敗経路で印を忘れない。
pub struct GroupWriter(Arc<Group>);

impl GroupWriter {
    /// 上限を超えたら `false`。その区切りはそこで終わりにする。
    pub fn push(&self, frame: Payload) -> bool {
        self.0.state.send_if_modified(|state| {
            let fits = state.bytes + frame.len() <= MAX_GROUP_BYTES;
            if fits {
                state.bytes += frame.len();
                state.frames.push(frame);
            }
            fits
        })
    }
}

impl Drop for GroupWriter {
    fn drop(&mut self) {
        self.0.state.send_modify(|state| state.finished = true);
    }
}

#[derive(Default)]
struct Slot {
    publisher: u64,
    /// 落とすと、いまの配信者の `evicted` が解ける。
    evict: Option<oneshot::Sender<()>>,
    next_sequence: u64,
}

pub struct Broadcast {
    slot: Mutex<Slot>,
    pub live: watch::Sender<bool>,
    pub newest: watch::Sender<Option<Arc<Group>>>,
    pub audio: broadcast::Sender<Payload>,
}

/// 配信者の席。
pub struct Publisher {
    id: u64,
    /// 区切りの番号の下駄。配信を始め直しても、視聴者から見た番号は増え続ける。
    base: u64,
}

impl Broadcast {
    pub fn new() -> Self {
        Self {
            slot: Mutex::default(),
            live: watch::Sender::new(false),
            newest: watch::Sender::new(None),
            audio: broadcast::Sender::new(AUDIO_BACKLOG),
        }
    }

    /// 席に着く。**先客がいれば追い出す。** 回線が切れた OBS が繋ぎ直すとき、
    /// 前の接続はアイドルタイムアウトまで残っている。断ると、その間戻れない。
    pub fn seat(&self) -> (Publisher, oneshot::Receiver<()>) {
        let (evict, evicted) = oneshot::channel();
        let mut slot = self.lock();
        slot.publisher += 1;
        slot.evict = Some(evict);
        self.newest.send_replace(None);
        self.live.send_replace(true);
        (Publisher { id: slot.publisher, base: slot.next_sequence }, evicted)
    }

    /// 席を立つ。追い出された後なら何もしない (後任の配信を止めてしまう)。
    pub fn leave(&self, publisher: &Publisher) {
        let mut slot = self.lock();
        if slot.publisher == publisher.id {
            slot.evict = None;
            self.newest.send_replace(None);
            self.live.send_replace(false);
        }
    }

    /// 新しい区切りを始める。遅れて着いた古い区切りと、席を失った配信者は断る。
    pub fn open_group(&self, publisher: &Publisher, sequence: u64) -> Option<GroupWriter> {
        let mut slot = self.lock();
        let sequence = publisher.base.checked_add(sequence)?;
        if slot.publisher != publisher.id || slot.evict.is_none() || sequence < slot.next_sequence {
            return None;
        }
        slot.next_sequence = sequence.checked_add(1)?;
        let group = Arc::new(Group { sequence, state: watch::Sender::new(GroupState::default()) });
        self.newest.send_replace(Some(Arc::clone(&group)));
        Some(GroupWriter(group))
    }

    fn lock(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_newest(broadcast: &Broadcast) -> Option<u64> {
        broadcast.newest.borrow().as_ref().map(|group| group.sequence)
    }

    #[test]
    fn evicts_the_previous_publisher_and_keeps_numbers_growing() {
        let broadcast = Broadcast::new();
        let (first, mut evicted) = broadcast.seat();
        drop(broadcast.open_group(&first, 0).expect("is seated"));
        drop(broadcast.open_group(&first, 1).expect("is seated"));

        let (second, _still_seated) = broadcast.seat();
        assert!(matches!(evicted.try_recv(), Err(oneshot::error::TryRecvError::Closed)));
        assert!(broadcast.open_group(&first, 2).is_none());
        // 追い出された側の後始末が、後任の配信を止めない。
        broadcast.leave(&first);
        assert!(*broadcast.live.borrow());

        drop(broadcast.open_group(&second, 0).expect("is seated"));
        assert_eq!(read_newest(&broadcast), Some(2));
        broadcast.leave(&second);
        assert!(!*broadcast.live.borrow());
        assert_eq!(read_newest(&broadcast), None);
        assert!(broadcast.open_group(&second, 1).is_none());
    }

    #[test]
    fn refuses_a_group_that_arrives_late() {
        let broadcast = Broadcast::new();
        let (publisher, _seat) = broadcast.seat();
        drop(broadcast.open_group(&publisher, 5).expect("is newer"));
        assert!(broadcast.open_group(&publisher, 4).is_none());
        assert!(broadcast.open_group(&publisher, u64::MAX).is_none());
        assert_eq!(read_newest(&broadcast), Some(5));
    }

    #[test]
    fn keeps_a_group_for_late_viewers_and_bounds_it() {
        let broadcast = Broadcast::new();
        let (publisher, _seat) = broadcast.seat();
        let writer = broadcast.open_group(&publisher, 0).expect("is seated");
        let half: Payload = vec![0; MAX_GROUP_BYTES / 2].into();
        assert!(writer.push(Arc::clone(&half)));
        assert!(writer.push(half));
        assert!(!writer.push(vec![0].into()));

        let group = broadcast.newest.borrow().clone().expect("has begun");
        assert_eq!(group.state.borrow().frames.len(), 2);
        assert!(!group.state.borrow().finished);
        drop(writer);
        assert!(group.state.borrow().finished);
    }
}
