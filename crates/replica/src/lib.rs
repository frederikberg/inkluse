//! The local store, in one of two profiles ([`Profile`]):
//!
//! - **index**, what a phone keeps: identities, message keys, the plaintext
//!   hashes of archived media, people's identifiers, redaction notes, the
//!   snapshots seen and the progress of an unfinished blob. No entry bytes,
//!   no projected rows, no search tables. A plain SQLite file.
//! - **full**, the local copy on a computer: everything the index holds,
//!   every verified entry and the rows projected from them, searchable. One
//!   SQLCipher file keyed with the reader's local key `LC` (spec/format.md
//!   §3.2); only with the `sqlcipher` feature, which the phone build leaves
//!   out (it brings OpenSSL).
//!
//! The importer's questions ([`Replica::recognise`], [`Replica::knows_file`],
//! [`Replica::known_recipient`], [`Replica::suppresses_message`],
//! [`Replica::snapshots`]) are the same code in both profiles.
//!
//! - [`Replica::apply`] takes what a sync verified and opened ([`Update`]):
//!   idempotent, in any order, retracting what a redaction names.
//! - [`sync::sync`] feeds a store's verified records into it through the
//!   client's reader, with the reader state committed beside the rows.
//! - [`Replica::search`], [`Replica::read`], [`Replica::stats`], the lists,
//!   and [`Replica::sql`] (read-only, documented views only) answer queries
//!   on a full copy, through the seatbelts ([`Seatbelts`]). None of them
//!   returns the account's own data or Signal's `BackupInfo`; those are
//!   owner-only and reachable through [`Replica::owner`] alone.

use std::fmt;
#[cfg(feature = "sqlcipher")]
use std::fs;
#[cfg(feature = "sqlcipher")]
use std::io::Write;
use std::path::{Path, PathBuf};

use inkluse_core::keys::DeviceId;
#[cfg(feature = "sqlcipher")]
use inkluse_core::keys::ReaderKey;
use inkluse_core::record;
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use zeroize::Zeroizing;

mod apply;
mod known;
pub mod owner;
mod query;
mod restrict;
pub mod schema;
mod sql;
pub mod sync;

pub use apply::Applied;
pub use known::{BlobProgress, Recognition, SnapshotSeen};
pub use owner::{Owner, RedactionPlan};
pub use query::{
    Around, ChatSummary, Filter, GroupBy, MessageView, PersonSummary, SearchHit, StatRow, Stats,
    StatsQuery, StoredBlob,
};
pub use restrict::Seatbelts;
pub use sql::{SqlLimits, SqlResult};

/// Where an entry sits in its device's stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Position {
    pub device: DeviceId,
    pub generation: u32,
    pub epoch: u32,
    pub seq: u32,
}

impl Position {
    pub fn new(device: DeviceId, p: record::Position) -> Self {
        Position {
            device,
            generation: p.generation,
            epoch: p.epoch,
            seq: p.seq,
        }
    }
}

/// The signature class a record was verified under (spec/format.md §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Sealed {
    /// Under a valid mark.
    Ed25519,
    /// Under a valid seal.
    Full,
}

impl Sealed {
    fn as_str(self) -> &'static str {
        match self {
            Sealed::Ed25519 => "ed25519",
            Sealed::Full => "full",
        }
    }
}

/// One thing a sync hands the replica. Its `Debug` leaves out entry
/// plaintext.
#[derive(Clone)]
pub enum Update {
    /// A verified record of kind entry, opened.
    Entry {
        position: Position,
        /// `rh` of the record.
        record_hash: [u8; 128],
        sealed: Sealed,
        /// The encoded `Entry` exactly as opening returned it (`entry::open_entry`).
        entry: Vec<u8>,
    },
    /// A verified entry under a valid checkpoint that did not open.
    Unreadable {
        position: Position,
        record_hash: [u8; 128],
    },
    /// A verified redaction statement, with its note opened when the bundle
    /// holds the note's generation. Applying it deletes every entry it names
    /// and every row, index entry and media reference derived from them,
    /// now and when such an entry arrives later.
    Redaction {
        statement: inkluse_core::proto::Redaction,
        note: Option<inkluse_core::proto::RedactionNote>,
    },
    /// Every entry of `device` at or before `through` is under a valid seal.
    Seal {
        device: DeviceId,
        through: record::Position,
    },
    /// Entries of `device` after `after` (all of them with `None`) no longer
    /// count: a revocation cut or a fork. They and every row derived from
    /// them are deleted; a later entry at such a position is new.
    Retract {
        device: DeviceId,
        after: Option<record::Position>,
    },
}

impl fmt::Debug for Update {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Update::Entry {
                position,
                sealed,
                entry,
                ..
            } => f
                .debug_struct("Entry")
                .field("position", position)
                .field("sealed", sealed)
                .field("entry_len", &entry.len())
                .finish_non_exhaustive(),
            Update::Unreadable { position, .. } => f
                .debug_struct("Unreadable")
                .field("position", position)
                .finish_non_exhaustive(),
            Update::Redaction { statement, note } => f
                .debug_struct("Redaction")
                .field("targets", &statement.targets.len())
                .field("blobs", &statement.blob_ids.len())
                .field("note", &note.is_some())
                .finish(),
            Update::Seal { device, through } => f
                .debug_struct("Seal")
                .field("device", device)
                .field("through", through)
                .finish(),
            Update::Retract { device, after } => f
                .debug_struct("Retract")
                .field("device", device)
                .field("after", after)
                .finish(),
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Sqlite(rusqlite::Error),
    Io(std::io::Error),
    /// No reader key in the bundle opens the replica.
    WrongKey,
    /// The replica was written by a newer version.
    NewerSchema(i64),
    /// A second, different record at a position the replica already holds.
    Conflict(Position),
    /// An entry that does not decode as `Entry`.
    BadEntry(Position),
    /// `sql` refused the statement.
    Refused(String),
    /// `sql` ran past its time limit.
    TimedOut,
    /// A query argument out of range.
    Invalid(&'static str),
    /// The file is a store of the other profile, or the call needs a full
    /// copy and this is an index.
    Profile(Profile),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Sqlite(e) => write!(f, "replica: {e}"),
            Error::Io(e) => write!(f, "replica file: {e}"),
            Error::WrongKey => f.write_str("no reader key in the bundle opens this replica"),
            Error::NewerSchema(v) => write!(f, "replica schema {v} is newer than this version"),
            Error::Conflict(p) => write!(
                f,
                "a different record at gen {} epoch {} seq {} is already applied",
                p.generation, p.epoch, p.seq
            ),
            Error::BadEntry(p) => write!(
                f,
                "entry at gen {} epoch {} seq {} does not decode",
                p.generation, p.epoch, p.seq
            ),
            Error::Refused(why) => write!(f, "refused: {why}"),
            Error::TimedOut => f.write_str("query ran past its time limit"),
            Error::Invalid(what) => write!(f, "invalid argument: {what}"),
            Error::Profile(p) => {
                write!(f, "not possible on a local store of profile {}", p.as_str())
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Sqlite(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

/// The two shapes of the local store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// What a phone keeps: what the importer asks, nothing to read.
    Index,
    /// The searchable local copy on a computer.
    Full,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Index => "index",
            Profile::Full => "full",
        }
    }
}

/// An open replica.
pub struct Replica {
    conn: Connection,
    path: PathBuf,
    profile: Profile,
    /// The SQLCipher key of a full copy.
    key: Option<Zeroizing<[u8; 32]>>,
    seatbelts: Seatbelts,
}

impl fmt::Debug for Replica {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Replica")
            .field("path", &self.path)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

/// `<replica>.salt`: the install salt, 32 bytes in clear beside a full copy.
pub fn salt_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".salt");
    PathBuf::from(p)
}

/// `PRAGMA <verb> = "x'<hex>'";`, built in place: the string never grows
/// past its capacity, so no unwiped copy of the key is left behind.
#[cfg(feature = "sqlcipher")]
fn key_pragma(verb: &str, key: &[u8; 32]) -> Zeroizing<String> {
    use std::fmt::Write;
    let mut s = Zeroizing::new(String::with_capacity(96));
    write!(s, "PRAGMA {verb} = \"x'").expect("a string");
    for b in key {
        write!(s, "{b:02x}").expect("a string");
    }
    s.push_str("'\";");
    debug_assert!(s.len() <= 96);
    s
}

/// Opens `path`, keyed with `key` when given, and checks the file is a
/// database under it.
fn open_file(
    path: &Path,
    #[allow(unused_variables)] key: Option<&[u8; 32]>,
    flags: OpenFlags,
) -> Result<Connection, Error> {
    let conn = Connection::open_with_flags(path, flags)?;
    #[cfg(feature = "sqlcipher")]
    if let Some(key) = key {
        // SQLCipher logs to standard error by default, a wrong key as a line
        // per page it fails to authenticate; the caller reports the error.
        conn.execute_batch("PRAGMA cipher_log_level = NONE;")?;
        conn.execute_batch(&key_pragma("key", key))?;
    }
    match conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    }) {
        Ok(_) => Ok(conn),
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::NotADatabase =>
        {
            Err(Error::WrongKey)
        }
        Err(e) => Err(e.into()),
    }
}

const CREATE: OpenFlags = OpenFlags::SQLITE_OPEN_READ_WRITE
    .union(OpenFlags::SQLITE_OPEN_CREATE)
    .union(OpenFlags::SQLITE_OPEN_NO_MUTEX);

impl Replica {
    /// Opens the index at `path`, creating it if it does not exist.
    pub fn open_index(path: &Path) -> Result<Replica, Error> {
        let conn = match open_file(path, None, CREATE) {
            // an encrypted file: a full copy
            Err(Error::WrongKey) => return Err(Error::Profile(Profile::Full)),
            r => r?,
        };
        Replica::prepared(conn, path, Profile::Index, None)
    }

    /// Opens the full copy at `path`, creating it and its salt file if
    /// neither exists. `readers` is the bundle's reader keys; the copy is
    /// keyed with the newest generation's `LC`, and one still keyed with an
    /// older generation is re-keyed to it here.
    #[cfg(feature = "sqlcipher")]
    pub fn open_full(path: &Path, readers: &[ReaderKey]) -> Result<Replica, Error> {
        let mut readers: Vec<&ReaderKey> = readers.iter().collect();
        readers.sort_by_key(|r| std::cmp::Reverse(r.generation()));
        let newest = *readers.first().ok_or(Error::Invalid("no reader key"))?;
        let salt_file = salt_path(path);
        let fresh = !path.exists();
        let salt: [u8; 32] = if fresh && !salt_file.exists() {
            let salt = inkluse_core::primitives::os_random::<32>();
            write_new(&salt_file, &salt)?;
            salt
        } else {
            fs::read(&salt_file)?
                .try_into()
                .map_err(|_| Error::Invalid("salt file is not 32 bytes"))?
        };
        let key = newest.local_key(&salt);
        let conn = match open_file(path, Some(&key), CREATE) {
            Ok(c) => c,
            Err(Error::WrongKey) => {
                let mut opened = None;
                for older in &readers[1..] {
                    let old = older.local_key(&salt);
                    match open_file(path, Some(&old), CREATE) {
                        Ok(c) => {
                            opened = Some(c);
                            break;
                        }
                        Err(Error::WrongKey) => continue,
                        Err(e) => return Err(e),
                    }
                }
                let conn = opened.ok_or(Error::WrongKey)?;
                conn.execute_batch(&key_pragma("rekey", &key))?;
                conn
            }
            Err(e) => return Err(e),
        };
        Replica::prepared(conn, path, Profile::Full, Some(key))
    }

    fn prepared(
        conn: Connection,
        path: &Path,
        profile: Profile,
        key: Option<Zeroizing<[u8; 32]>>,
    ) -> Result<Replica, Error> {
        let replica = Replica {
            conn,
            path: path.to_owned(),
            profile,
            key,
            seatbelts: Seatbelts::default(),
        };
        replica.prepare()?;
        Ok(replica)
    }

    fn prepare(&self) -> Result<(), Error> {
        self.conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA secure_delete = ON; PRAGMA foreign_keys = ON;",
        )?;
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        match version {
            0 => {
                let tx = self.conn.unchecked_transaction()?;
                tx.execute_batch(schema::TABLES)?;
                if self.profile == Profile::Full {
                    tx.execute_batch(schema::FULL_TABLES)?;
                    tx.execute_batch(&schema::create_views())?;
                }
                tx.execute(
                    "INSERT INTO meta VALUES ('profile', ?1)",
                    [self.profile.as_str()],
                )?;
                tx.execute_batch(&format!("PRAGMA user_version = {};", schema::VERSION))?;
                tx.commit()?;
            }
            1 | schema::VERSION => {
                let stored: String = self.conn.query_row(
                    "SELECT CAST(value AS TEXT) FROM meta WHERE key = 'profile'",
                    [],
                    |r| r.get(0),
                )?;
                if stored != self.profile.as_str() {
                    return Err(Error::Profile(match stored.as_str() {
                        "index" => Profile::Index,
                        _ => Profile::Full,
                    }));
                }
                // Version 1 differs in its views alone.
                if version == 1 {
                    let tx = self.conn.unchecked_transaction()?;
                    if self.profile == Profile::Full {
                        tx.execute_batch(&schema::drop_views())?;
                        tx.execute_batch(&schema::create_views())?;
                    }
                    tx.execute_batch(&format!("PRAGMA user_version = {};", schema::VERSION))?;
                    tx.commit()?;
                }
            }
            v => return Err(Error::NewerSchema(v)),
        }
        Ok(())
    }

    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// Fails unless this is a full copy.
    fn full(&self) -> Result<(), Error> {
        match self.profile {
            Profile::Full => Ok(()),
            p => Err(Error::Profile(p)),
        }
    }

    /// The seatbelts every read applies from now on ([`Seatbelts`]); the
    /// strictest until set.
    pub fn set_seatbelts(&mut self, seatbelts: Seatbelts) {
        self.seatbelts = seatbelts;
    }

    /// A second connection to the same file, read-only, through which every
    /// read goes: the documented views on it are the seatbelted ones
    /// ([`Seatbelts`]).
    fn reader(&self) -> Result<Connection, Error> {
        self.full()?;
        let conn = open_file(
            &self.path,
            self.key.as_deref(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        restrict::apply(&conn, &self.seatbelts)?;
        conn.execute_batch("PRAGMA query_only = ON;")?;
        Ok(conn)
    }

    /// A value the caller keeps beside the data, such as a sync cursor;
    /// written by [`Replica::apply`] in the same transaction as the data.
    pub fn state(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        use rusqlite::OptionalExtension;
        Ok(self
            .conn
            .query_row("SELECT value FROM state WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// The documented views: what `sql` may read, and what scripts may rely on.
    pub fn schema() -> &'static [schema::View] {
        schema::VIEWS
    }

    /// Writes what the seatbelts let through as a plain, unencrypted SQLite
    /// file at `path`, which must not exist: one table per documented view,
    /// with the view's name and columns. No internal table, reader state or
    /// blob key is in it.
    #[cfg(feature = "sqlcipher")]
    pub fn export_views(&self, path: &Path) -> Result<(), Error> {
        self.full()?;
        if path.exists() {
            return Err(Error::Invalid("the export file exists already"));
        }
        let target = path
            .to_str()
            .ok_or(Error::Invalid("the export path is not UTF-8"))?;
        // Attached files take this connection's flags: it may create one.
        let conn = open_file(&self.path, self.key.as_deref(), CREATE)?;
        restrict::apply(&conn, &self.seatbelts)?;
        conn.execute("ATTACH DATABASE ?1 AS plain KEY ''", [target])?;
        let copied = schema::view_names().try_for_each(|name| {
            conn.execute_batch(&format!(
                "CREATE TABLE plain.{name} AS SELECT * FROM temp.{name};"
            ))
        });
        conn.execute_batch("DETACH DATABASE plain")?;
        Ok(copied?)
    }

    /// Access to the owner-only class: the account's own data and Signal's
    /// `BackupInfo`, on a full copy.
    pub fn owner(&self) -> Result<Owner<'_>, Error> {
        self.full()?;
        Ok(Owner::new(&self.conn))
    }
}

/// Writes a new file readable by its owner only; refuses to overwrite one.
#[cfg(feature = "sqlcipher")]
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(all(test, feature = "sqlcipher"))]
mod tests {
    use super::*;

    #[test]
    fn a_copy_of_an_older_version_gets_the_current_views() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replica.db");
        let readers = [ReaderKey::from_bytes(1, [1; 64]).unwrap()];
        let people = |r: &Replica| -> String {
            r.conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE name = 'people'",
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        };
        let current = people(&Replica::open_full(&path, &readers).unwrap());
        {
            let r = Replica::open_full(&path, &readers).unwrap();
            r.conn
                .execute_batch(
                    "DROP VIEW people; CREATE VIEW people AS SELECT 'stale' AS id; PRAGMA user_version = 1;",
                )
                .unwrap();
        }
        let r = Replica::open_full(&path, &readers).unwrap();
        assert_eq!(people(&r), current);
        let version: i64 = r
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, schema::VERSION);
    }
}
