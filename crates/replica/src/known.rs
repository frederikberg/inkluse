//! What the importer asks the local store, answered from the tables both
//! profiles keep, so the phone's index and a computer's full copy decide
//! alike: whether an observation is archived, whether its message is,
//! whether a file is or a redaction names it, under which identifier a
//! person was first known, whether a redaction suppresses a message, which
//! snapshots were seen, and what upload a run left unfinished.

use inkluse_core::proto;
use inkluse_model::project::MessageKey;
use inkluse_model::stable;
use rusqlite::{OptionalExtension, params, params_from_iter};
use serde::Serialize;

use crate::apply::SUPPRESSED;
use crate::{Error, Replica};

/// What the store knows of one observed frame ([`Replica::recognise`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recognition {
    /// Its identity is archived, noted, or named by a redaction: nothing to
    /// write.
    Known,
    /// Its identity under an earlier field table is archived and the frame
    /// is unchanged: nothing to write; the caller notes the new identity
    /// ([`Replica::note_identity`]).
    KnownUnderEarlierTable { archived: [u8; 64] },
    /// A new observation of a message the store holds: an edit, a reaction,
    /// an attachment Signal has since downloaded.
    Changed,
    /// Neither the observation nor its message is known.
    New,
}

/// A snapshot of Signal's folder an import has authenticated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotSeen {
    /// The HMAC tag at the end of its `main`.
    pub tag: [u8; 32],
    pub name: String,
    pub backup_time_ms: i64,
    /// Its text is archived.
    pub text_archived: bool,
    /// It had its manifest, Signal's completion marker.
    pub complete: bool,
}

/// An upload a run left unfinished (spec/format.md §10.1).
#[derive(Clone, PartialEq, Eq)]
pub struct BlobProgress {
    pub blob_id: [u8; 16],
    /// The blob secret `BS`, sealed under `LC` by the writer.
    pub sealed_secret: Vec<u8>,
    /// `h`, the file's plaintext hash (format.md §7).
    pub plaintext_hash: [u8; 128],
    /// Signal's `plaintextHash` of the file.
    pub signal_plaintext_hash: [u8; 32],
    /// The first chunk the vault does not hold yet.
    pub next_chunk: u32,
}

impl std::fmt::Debug for BlobProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobProgress")
            .field("blob_id", &self.blob_id)
            .field("next_chunk", &self.next_chunk)
            .finish_non_exhaustive()
    }
}

fn array<const N: usize>(v: Vec<u8>, what: &'static str) -> Result<[u8; N], Error> {
    v.try_into().map_err(|_| Error::Invalid(what))
}

impl Replica {
    /// Whether the store holds an observation with this identity, has noted
    /// it beside one, or a redaction note names it: the importer writes none
    /// of them again.
    pub fn knows_identity(&self, identity: &[u8]) -> Result<bool, Error> {
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM observations WHERE identity = ?1)
                 OR EXISTS (SELECT 1 FROM identity_aliases WHERE identity = ?1)
                 OR EXISTS (SELECT 1 FROM suppressed_identities WHERE identity = ?1)",
            [identity],
            |r| r.get(0),
        )?)
    }

    /// Whether the store holds an observation of the message with this key
    /// (`inkluse_model::message_key`).
    pub fn knows_message(&self, key: &MessageKey) -> Result<bool, Error> {
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM observations WHERE message = ?1)",
            [&key[..]],
            |r| r.get(0),
        )?)
    }

    /// The messages the store holds an observation of: what the breaker's
    /// share of changed messages is taken of.
    pub fn known_messages(&self) -> Result<u64, Error> {
        Ok(self.conn.query_row(
            "SELECT count(DISTINCT message) FROM observations WHERE message IS NOT NULL",
            [],
            |r| r.get::<_, i64>(0),
        )? as u64)
    }

    /// What the store knows of one observed frame. `identity`: under the
    /// current field table; `earlier`: under each earlier one whose strip
    /// left the same bytes (`inkluse_model::earlier_identities`);
    /// `message`: its message key, `None` for a frame of anything else.
    pub fn recognise(
        &self,
        identity: &[u8; 64],
        earlier: &[[u8; 64]],
        message: Option<&MessageKey>,
    ) -> Result<Recognition, Error> {
        if self.knows_identity(identity)? {
            return Ok(Recognition::Known);
        }
        for e in earlier {
            if self.knows_identity(e)? {
                return Ok(Recognition::KnownUnderEarlierTable { archived: *e });
            }
        }
        Ok(match message {
            Some(m) if self.knows_message(m)? => Recognition::Changed,
            _ => Recognition::New,
        })
    }

    /// Notes `identity` beside the archived identity an earlier field table
    /// gave the same frame, so that the frame is known by it from now on.
    pub fn note_identity(&mut self, identity: &[u8; 64], archived: &[u8; 64]) -> Result<(), Error> {
        self.conn.execute(
            "INSERT OR IGNORE INTO identity_aliases VALUES (?1, ?2)",
            params![&identity[..], &archived[..]],
        )?;
        Ok(())
    }

    /// Whether the archive holds the file with Signal's plaintext hash
    /// `hash` (media is stored once per content), or a redaction note names
    /// it: the importer uploads neither.
    pub fn knows_file(&self, hash: &[u8; 32]) -> Result<bool, Error> {
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM t_media WHERE plaintext_hash = ?1)
                 OR EXISTS (SELECT 1 FROM suppressed_files WHERE plaintext_hash = ?1)",
            [&hash[..]],
            |r| r.get(0),
        )?)
    }

    /// Whether a redaction note names the message `(chat, author, sent time)`.
    pub fn suppresses_message(
        &self,
        chat: &proto::StableId,
        author: &proto::StableId,
        sent_ms: i64,
    ) -> Result<bool, Error> {
        Ok(self.conn.query_row(
            SUPPRESSED,
            params![stable::text(chat), stable::text(author), sent_ms],
            |r| r.get(0),
        )?)
    }

    /// The stable identifier under which the store first knew any of these
    /// identifiers of one recipient (spec/field-table.md, Stable
    /// identifiers): what [`inkluse_model::SnapshotBuilder::finish`] asks.
    pub fn known_recipient(
        &self,
        candidates: &[proto::StableId],
    ) -> Result<Option<proto::StableId>, Error> {
        if candidates.is_empty() {
            return Ok(None);
        }
        let texts: Vec<String> = candidates.iter().map(stable::text).collect();
        let marks = vec!["?"; texts.len()].join(", ");
        let found: Option<String> = self
            .conn
            .query_row(
                &format!(
                    "SELECT i.recipient FROM observation_identifiers i
                     JOIN observations o ON o.id = i.observation
                     WHERE i.identifier IN ({marks})
                     GROUP BY i.recipient ORDER BY min(o.observed_at_ms), i.recipient LIMIT 1"
                ),
                params_from_iter(&texts),
                |r| r.get(0),
            )
            .optional()?;
        found
            .map(|t| stable::parse(&t).ok_or(Error::Invalid("stored stable id")))
            .transpose()
    }

    /// Every snapshot an import has authenticated, oldest backup first.
    pub fn snapshots(&self) -> Result<Vec<SnapshotSeen>, Error> {
        let mut st = self.conn.prepare(
            "SELECT tag, name, backup_time_ms, text_archived, complete FROM snapshots
             ORDER BY backup_time_ms, name",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
            ))
        })?;
        rows.map(|row| {
            let (tag, name, backup_time_ms, text_archived, complete) = row?;
            Ok(SnapshotSeen {
                tag: array(tag, "stored snapshot tag")?,
                name,
                backup_time_ms,
                text_archived,
                complete,
            })
        })
        .collect()
    }

    /// Records a snapshot, or what changed about one already seen.
    pub fn remember_snapshot(&mut self, s: &SnapshotSeen) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO snapshots VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (tag) DO UPDATE SET
                 name = excluded.name, backup_time_ms = excluded.backup_time_ms,
                 text_archived = excluded.text_archived, complete = excluded.complete",
            params![
                &s.tag[..],
                s.name,
                s.backup_time_ms,
                s.text_archived,
                s.complete
            ],
        )?;
        Ok(())
    }

    /// Every unfinished upload.
    pub fn blob_progress(&self) -> Result<Vec<BlobProgress>, Error> {
        let mut st = self.conn.prepare(
            "SELECT blob_id, sealed_secret, plaintext_hash, signal_plaintext_hash, next_chunk
             FROM blob_progress ORDER BY blob_id",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get(4)?,
            ))
        })?;
        rows.map(|row| {
            let (id, sealed_secret, h, signal, next_chunk) = row?;
            Ok(BlobProgress {
                blob_id: array(id, "stored blob id")?,
                sealed_secret,
                plaintext_hash: array(h, "stored blob hash")?,
                signal_plaintext_hash: array(signal, "stored plaintext hash")?,
                next_chunk,
            })
        })
        .collect()
    }

    /// Records an unfinished upload, or how far it has got.
    pub fn save_blob_progress(&mut self, p: &BlobProgress) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO blob_progress VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (blob_id) DO UPDATE SET
                 sealed_secret = excluded.sealed_secret, plaintext_hash = excluded.plaintext_hash,
                 signal_plaintext_hash = excluded.signal_plaintext_hash, next_chunk = excluded.next_chunk",
            params![
                &p.blob_id[..],
                p.sealed_secret,
                &p.plaintext_hash[..],
                &p.signal_plaintext_hash[..],
                p.next_chunk
            ],
        )?;
        Ok(())
    }

    /// Forgets an upload: finished, or dropped by the vault.
    pub fn clear_blob_progress(&mut self, blob_id: &[u8; 16]) -> Result<(), Error> {
        self.conn.execute(
            "DELETE FROM blob_progress WHERE blob_id = ?1",
            [&blob_id[..]],
        )?;
        Ok(())
    }
}
