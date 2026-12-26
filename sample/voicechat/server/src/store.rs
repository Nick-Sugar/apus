//! SQLite に置くもの: サーバ (Discord でいうギルド)、チャンネル、発言。
//!
//! 誰がどのボイスチャンネルにいるかは置かない。接続が切れれば消える状態なので
//! メモリ (`hub.rs`) で持つ。

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

/// 1 度に返す発言の数。古いものは返さない。
pub const HISTORY_LEN: i64 = 50;

/// 誰でも作れるので、増やし続けられないよう上限を置く。
const MAX_GUILDS: i64 = 32;
const MAX_CHANNELS_PER_GUILD: i64 = 32;

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS guilds (
    id   INTEGER PRIMARY KEY,
    name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS channels (
    id       INTEGER PRIMARY KEY,
    guild_id INTEGER NOT NULL REFERENCES guilds (id),
    name     TEXT NOT NULL,
    kind     TEXT NOT NULL CHECK (kind IN ('text', 'voice'))
);
CREATE TABLE IF NOT EXISTS messages (
    id         INTEGER PRIMARY KEY,
    channel_id INTEGER NOT NULL REFERENCES channels (id),
    author     TEXT NOT NULL,
    body       TEXT NOT NULL,
    at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS messages_by_channel ON messages (channel_id, id);
";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum ChannelKind {
    Text,
    Voice,
}

impl ChannelKind {
    fn to_sql(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Voice => "voice",
        }
    }

    fn from_sql(text: &str) -> Self {
        if text == "voice" { Self::Voice } else { Self::Text }
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Guild {
    pub id: i64,
    pub name: String,
    pub channels: Vec<Channel>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Channel {
    pub id: i64,
    pub guild: i64,
    pub name: String,
    pub kind: ChannelKind,
}

#[derive(Serialize, Clone, Debug)]
pub struct Message {
    pub id: i64,
    pub channel: i64,
    pub author: String,
    pub body: String,
    /// UNIX 時刻 (ミリ秒)。
    pub at: i64,
}

#[derive(Debug)]
pub enum StoreError {
    /// 利用者に見せてよい理由で断った。
    Refused(&'static str),
    Sqlite(rusqlite::Error),
    /// 作業用のスレッドが落ちた。
    Gone,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(reason) => f.write_str(reason),
            Self::Sqlite(error) => write!(f, "sqlite: {error}"),
            Self::Gone => f.write_str("the database worker stopped"),
        }
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

pub type StoreResult<T> = Result<T, StoreError>;

/// 接続 1 本を錠で囲って共有する。問い合わせは小さく、見本の規模では足りる。
#[derive(Clone)]
pub struct Store {
    connection: Arc<Mutex<Connection>>,
}

impl Store {
    pub fn open(path: &Path) -> StoreResult<Self> {
        Self::prepare(Connection::open(path)?)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> StoreResult<Self> {
        Self::prepare(Connection::open_in_memory()?)
    }

    fn prepare(mut connection: Connection) -> StoreResult<Self> {
        connection.execute_batch(SCHEMA)?;
        let guilds: i64 = connection.query_row("SELECT count(*) FROM guilds", [], |row| row.get(0))?;
        if guilds == 0 {
            create_guild(&mut connection, "apus")?;
        }
        Ok(Self { connection: Arc::new(Mutex::new(connection)) })
    }

    /// SQLite は止まる呼び出しなので、tokio の作業スレッドを塞がないよう逃がす。
    pub async fn run<T, F>(&self, job: F) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> StoreResult<T> + Send + 'static,
    {
        let connection = Arc::clone(&self.connection);
        tokio::task::spawn_blocking(move || {
            let mut connection = connection.lock().unwrap_or_else(PoisonError::into_inner);
            job(&mut connection)
        })
        .await
        .map_err(|_| StoreError::Gone)?
    }
}

pub fn list_guilds(connection: &Connection) -> StoreResult<Vec<Guild>> {
    let mut guilds: Vec<Guild> = connection
        .prepare("SELECT id, name FROM guilds ORDER BY id")?
        .query_map([], |row| Ok(Guild { id: row.get(0)?, name: row.get(1)?, channels: Vec::new() }))?
        .collect::<rusqlite::Result<_>>()?;
    let mut statement =
        connection.prepare("SELECT id, guild_id, name, kind FROM channels ORDER BY id")?;
    for channel in statement.query_map([], read_channel)? {
        let channel = channel?;
        if let Some(guild) = guilds.iter_mut().find(|guild| guild.id == channel.guild) {
            guild.channels.push(channel);
        }
    }
    Ok(guilds)
}

/// Discord と同じく、テキストとボイスを 1 つずつ添えて作る。
pub fn create_guild(connection: &mut Connection, name: &str) -> StoreResult<Guild> {
    let transaction = connection.transaction()?;
    let count: i64 = transaction.query_row("SELECT count(*) FROM guilds", [], |row| row.get(0))?;
    if count >= MAX_GUILDS {
        return Err(StoreError::Refused("too many servers"));
    }
    transaction.execute("INSERT INTO guilds (name) VALUES (?1)", params![name])?;
    let id = transaction.last_insert_rowid();
    let mut channels = Vec::new();
    for (name, kind) in [("general", ChannelKind::Text), ("Lounge", ChannelKind::Voice)] {
        transaction.execute(
            "INSERT INTO channels (guild_id, name, kind) VALUES (?1, ?2, ?3)",
            params![id, name, kind.to_sql()],
        )?;
        channels.push(Channel {
            id: transaction.last_insert_rowid(),
            guild: id,
            name: name.to_owned(),
            kind,
        });
    }
    transaction.commit()?;
    Ok(Guild { id, name: name.to_owned(), channels })
}

pub fn create_channel(
    connection: &mut Connection,
    guild: i64,
    name: &str,
    kind: ChannelKind,
) -> StoreResult<Channel> {
    let transaction = connection.transaction()?;
    let exists = transaction
        .query_row("SELECT 1 FROM guilds WHERE id = ?1", params![guild], |_| Ok(()))
        .optional()?;
    if exists.is_none() {
        return Err(StoreError::Refused("no such server"));
    }
    let count: i64 = transaction.query_row(
        "SELECT count(*) FROM channels WHERE guild_id = ?1",
        params![guild],
        |row| row.get(0),
    )?;
    if count >= MAX_CHANNELS_PER_GUILD {
        return Err(StoreError::Refused("too many channels"));
    }
    transaction.execute(
        "INSERT INTO channels (guild_id, name, kind) VALUES (?1, ?2, ?3)",
        params![guild, name, kind.to_sql()],
    )?;
    let id = transaction.last_insert_rowid();
    transaction.commit()?;
    Ok(Channel { id, guild, name: name.to_owned(), kind })
}

pub fn find_channel(connection: &Connection, id: i64) -> StoreResult<Option<Channel>> {
    Ok(connection
        .query_row(
            "SELECT id, guild_id, name, kind FROM channels WHERE id = ?1",
            params![id],
            read_channel,
        )
        .optional()?)
}

pub fn insert_message(
    connection: &Connection,
    channel: i64,
    author: &str,
    body: &str,
    at: i64,
) -> StoreResult<Message> {
    match find_channel(connection, channel)? {
        Some(found) if found.kind == ChannelKind::Text => {}
        Some(_) => return Err(StoreError::Refused("not a text channel")),
        None => return Err(StoreError::Refused("no such channel")),
    }
    connection.execute(
        "INSERT INTO messages (channel_id, author, body, at) VALUES (?1, ?2, ?3, ?4)",
        params![channel, author, body, at],
    )?;
    Ok(Message {
        id: connection.last_insert_rowid(),
        channel,
        author: author.to_owned(),
        body: body.to_owned(),
        at,
    })
}

/// 新しいほうから [`HISTORY_LEN`] 件を、古い順に並べて返す。
pub fn read_history(connection: &Connection, channel: i64) -> StoreResult<Vec<Message>> {
    let mut messages: Vec<Message> = connection
        .prepare(
            "SELECT id, channel_id, author, body, at FROM messages
             WHERE channel_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?
        .query_map(params![channel, HISTORY_LEN], |row| {
            Ok(Message {
                id: row.get(0)?,
                channel: row.get(1)?,
                author: row.get(2)?,
                body: row.get(3)?,
                at: row.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    messages.reverse();
    Ok(messages)
}

fn read_channel(row: &rusqlite::Row<'_>) -> rusqlite::Result<Channel> {
    let kind: String = row.get(3)?;
    Ok(Channel { id: row.get(0)?, guild: row.get(1)?, name: row.get(2)?, kind: ChannelKind::from_sql(&kind) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open() -> Connection {
        let store = Store::open_in_memory().unwrap();
        Arc::try_unwrap(store.connection).ok().unwrap().into_inner().unwrap()
    }

    #[test]
    fn seeds_one_server_with_a_text_and_a_voice_channel() {
        let guilds = list_guilds(&open()).unwrap();
        assert_eq!(guilds.len(), 1);
        let kinds: Vec<_> = guilds[0].channels.iter().map(|channel| channel.kind).collect();
        assert_eq!(kinds, [ChannelKind::Text, ChannelKind::Voice]);
    }

    #[test]
    fn returns_the_newest_messages_in_the_order_they_were_said() {
        let connection = open();
        let text = list_guilds(&connection).unwrap()[0].channels[0].id;
        for n in 0..HISTORY_LEN + 5 {
            insert_message(&connection, text, "alice", &n.to_string(), n).unwrap();
        }
        let history = read_history(&connection, text).unwrap();
        assert_eq!(history.len() as i64, HISTORY_LEN);
        assert_eq!(history.first().unwrap().body, "5");
        assert_eq!(history.last().unwrap().body, (HISTORY_LEN + 4).to_string());
    }

    #[test]
    fn refuses_to_store_a_message_in_a_voice_channel_or_nowhere() {
        let connection = open();
        let voice = list_guilds(&connection).unwrap()[0].channels[1].id;
        assert!(matches!(insert_message(&connection, voice, "a", "b", 0), Err(StoreError::Refused(_))));
        assert!(matches!(insert_message(&connection, 999, "a", "b", 0), Err(StoreError::Refused(_))));
    }

    #[test]
    fn stops_creating_servers_at_the_limit() {
        let mut connection = open();
        for _ in 1..MAX_GUILDS {
            create_guild(&mut connection, "x").unwrap();
        }
        assert!(matches!(create_guild(&mut connection, "x"), Err(StoreError::Refused(_))));
        assert!(matches!(
            create_channel(&mut connection, 999, "x", ChannelKind::Text),
            Err(StoreError::Refused(_))
        ));
    }
}
