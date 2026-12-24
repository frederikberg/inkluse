//! Entry semantics, the canonical identity walker, projection of Signal frames into rows.
//!
//! - [`walker`] turns one message of Signal's backup into the parts of an
//!   `Observation` by the field table in `spec/field-table.md` ([`table`]).
//! - [`snapshot`] resolves one backup's local numbers to stable identifiers.
//! - [`project`] reads an `Observation` back into rows: people, chats,
//!   messages with their revisions, reactions, attachments and receipts.
//! - [`table`] holds every released version of the field table; identity is
//!   a hash of content alone, so a later table re-imports only what it
//!   changes ([`walker::earlier_identities`]).

use std::fmt;

use inkluse_core::proto::{LocalRefKind, Observation, RawKind, Source};
use prost::Message;
use prost::bytes::Bytes;

pub mod descriptor;
pub mod project;
pub mod snapshot;
pub mod stable;
pub mod table;
pub mod walker;
pub mod wire;

pub use snapshot::{Snapshot, SnapshotBuilder};
pub use walker::{Observed, earlier_identities, observe};

/// Signal's backup messages, generated from the vendored `backup.proto`.
#[allow(clippy::all, clippy::pedantic)]
pub mod signal {
    include!(concat!(env!("OUT_DIR"), "/signal.backup.rs"));
}

/// Why a frame was not turned into an observation, or an observation not into
/// rows. The variants name the rule, never the frame's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The bytes break a wire rule of the walker, inside the named message.
    Wire { at: String, error: wire::WireError },
    /// A local number the snapshot does not define.
    UnresolvedRef { kind: LocalRefKind, local_id: u64 },
    /// A local number the snapshot defines more than once.
    AmbiguousRef { kind: LocalRefKind, local_id: u64 },
    /// A raw kind this version does not read.
    UnsupportedRawKind,
    /// The generated types refused the bytes of the named message.
    Decode(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Wire { at, error } => write!(f, "malformed {at}: {error}"),
            Error::UnresolvedRef { kind, local_id } => {
                write!(f, "unresolved {} reference {local_id}", kind.as_str_name())
            }
            Error::AmbiguousRef { kind, local_id } => {
                write!(f, "{} {local_id} defined twice", kind.as_str_name())
            }
            Error::UnsupportedRawKind => f.write_str("unsupported raw kind"),
            Error::Decode(what) => write!(f, "{what} does not decode"),
        }
    }
}

impl std::error::Error for Error {}

/// The `Observation` an importer seals for one message of Signal's on-device
/// backup observed under the current table. `account_id`: the source
/// account, Signal's backup id from the snapshot's `metadata`.
pub fn observation(
    kind: RawKind,
    observed: Observed,
    account_id: [u8; 16],
    observed_at_ms: i64,
    snapshot: &str,
) -> Observation {
    Observation {
        source: Source::SignalBackup as i32,
        raw_kind: kind as i32,
        account_id: Bytes::copy_from_slice(&account_id),
        raw: Bytes::from(observed.raw),
        observed_at_ms,
        identity: Bytes::copy_from_slice(&observed.identity),
        canonical_table: table::current().version,
        refs: observed.refs,
        snapshot: snapshot.to_owned(),
        stripped: observed.stripped,
        message_ordinal: observed.message_ordinal,
    }
}

/// `BackupInfo.currentAppVersion` as the backup carries it, for the import
/// report: recorded, never checked. Empty when the writer states none, as
/// Signal Android does. `backup_info`: the leading `BackupInfo` as read,
/// before stripping.
pub fn app_version(backup_info: &[u8]) -> Result<String, Error> {
    let clean = walker::decodable(RawKind::BackupInfo, backup_info)?;
    let info =
        signal::BackupInfo::decode(clean.as_slice()).map_err(|_| Error::Decode("BackupInfo"))?;
    Ok(info.current_app_version)
}

/// The key of the message an observation is of ([`project::message_key`]);
/// `None` for an observation of anything else.
pub fn message_key(obs: &Observation) -> Result<Option<project::MessageKey>, Error> {
    Ok(match project::project(obs)? {
        project::Projection::Message(m) => Some(m.key()),
        _ => None,
    })
}

/// Signal's name for an attachment's media: the lowercase hex of its
/// plaintext hash followed by its key (`Media.signal_media_name`, kept as
/// information; media is deduplicated and linked by the plaintext hash).
pub fn signal_media_name(plaintext_hash: &[u8], key: &[u8]) -> String {
    let mut b = plaintext_hash.to_vec();
    b.extend_from_slice(key);
    stable::hex(&b)
}
