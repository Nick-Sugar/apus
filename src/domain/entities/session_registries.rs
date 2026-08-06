//! セッションの台帳。
//!
//! 1 本の QUIC コネクション上に複数の WebTransport セッションが同居しうる
//! (draft-ietf-webtrans-http3 §3)。[`StreamRegistry`] と同じくソート済み `Vec` で保持する。
//!
//! [`StreamRegistry`]: crate::domain::entities::stream_registries::StreamRegistry

use crate::domain::entities::sessions::Session;
use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::domain::values::session_ids::SessionId;
use crate::domain::values::stream_ids::StreamId;

/// セッション ID 昇順に並んだセッション集合。
#[derive(Clone, Debug, Default)]
pub struct SessionRegistry {
    entries: Vec<Session>,
}

impl SessionRegistry {
    /// 空の台帳を作る。
    pub const fn new() -> Self {
        Self { entries: Vec::new() }
    }

    /// 登録されているセッション数を返す。
    pub fn count(&self) -> usize {
        self.entries.len()
    }

    /// セッションを登録する。同じ ID が既にあれば [`Http3ErrorCode::StreamCreationError`]。
    pub fn insert(&mut self, session: Session) -> Result<()> {
        match self.locate(session.to_id()) {
            Ok(_) => Err(Error::Http3(Http3ErrorCode::StreamCreationError)),
            Err(position) => {
                self.entries.insert(position, session);
                Ok(())
            }
        }
    }

    /// ID からセッションを参照する。
    pub fn find(&self, id: SessionId) -> Option<&Session> {
        self.locate(id).ok().map(|position| &self.entries[position])
    }

    /// ID からセッションを可変参照する。
    pub fn find_mut(&mut self, id: SessionId) -> Option<&mut Session> {
        self.locate(id).ok().map(|position| &mut self.entries[position])
    }

    /// ストリーム ID からそれが属するセッションを引く。
    pub fn find_by_stream(&self, stream_id: StreamId) -> Option<&Session> {
        self.entries
            .iter()
            .find(|session| session.iterate_streams().any(|attached| attached == stream_id))
    }

    /// ID のセッションを取り除く。
    pub fn remove(&mut self, id: SessionId) -> Option<Session> {
        self.locate(id).ok().map(|position| self.entries.remove(position))
    }

    /// 終端したセッションを取り除き、削除件数を返す。
    pub fn retain_active(&mut self) -> usize {
        let before = self.entries.len();
        self.entries.retain(|session| !session.to_state().is_terminal());
        before - self.entries.len()
    }

    /// すべてのセッションを ID 昇順で走査する。
    pub fn iterate(&self) -> impl Iterator<Item = &Session> {
        self.entries.iter()
    }

    /// ID の格納位置を二分探索する。
    fn locate(&self, id: SessionId) -> core::result::Result<usize, usize> {
        self.entries.binary_search_by(|session| session.to_id().cmp(&id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn begin_session(quarter: u64) -> Session {
        Session::begin(SessionId::try_from_quarter_id(quarter).expect("client bidi"))
    }

    #[test]
    fn keeps_sessions_sorted_by_id() {
        let mut registry = SessionRegistry::new();
        for quarter in [3u64, 1, 2] {
            registry.insert(begin_session(quarter)).expect("new id");
        }
        let ids: Vec<u64> = registry.iterate().map(|session| session.to_id().to_quarter_id()).collect();
        assert_eq!(ids, vec![1, 2, 3]);
    }

    #[test]
    fn rejects_a_duplicate_session() {
        let mut registry = SessionRegistry::new();
        registry.insert(begin_session(1)).expect("new id");
        assert!(matches!(
            registry.insert(begin_session(1)),
            Err(Error::Http3(Http3ErrorCode::StreamCreationError))
        ));
    }

    #[test]
    fn resolves_a_session_from_one_of_its_streams() {
        let mut registry = SessionRegistry::new();
        registry.insert(begin_session(1)).expect("new id");
        let id = SessionId::try_from_quarter_id(1).expect("client bidi");
        let session = registry.find_mut(id).expect("registered");
        session.record_connect_response(200, false).expect("2xx");
        let stream_id = StreamId::try_from_u64(16).expect("in range");
        session.attach_stream(stream_id).expect("established");

        assert_eq!(registry.find_by_stream(stream_id).map(Session::to_id), Some(id));
    }

    #[test]
    fn drops_sessions_that_reached_a_terminal_state() {
        let mut registry = SessionRegistry::new();
        registry.insert(begin_session(1)).expect("new id");
        registry.insert(begin_session(2)).expect("new id");
        let id = SessionId::try_from_quarter_id(1).expect("client bidi");
        registry.find_mut(id).expect("registered").finish();

        assert_eq!(registry.retain_active(), 1);
        assert_eq!(registry.count(), 1);
    }
}
