//! The owner-only class: what Signal's backup says about the account itself
//! (`AccountData`) and about each backup (`BackupInfo`). The strip rules keep
//! keys and the PIN out of these observations, but they still describe the
//! account, so nothing here is reachable through `search`, `read`, `stats`,
//! the lists or `sql`. The plan for redacting a message is here too: it
//! reads every observation, past the seatbelts.

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use crate::{Error, Position};

/// Read access to the owner-only class, from [`crate::Replica::owner`].
pub struct Owner<'a> {
    conn: &'a Connection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Account {
    pub username: Option<String>,
    pub given_name: String,
    pub family_name: String,
    pub bio_text: String,
    pub bio_emoji: String,
    pub avatar_url: String,
    pub observed_at_ms: i64,
    pub snapshot: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupInfo {
    pub snapshot: String,
    pub version: i64,
    pub backup_time_ms: i64,
}

impl<'a> Owner<'a> {
    pub(crate) fn new(conn: &'a Connection) -> Self {
        Owner { conn }
    }

    /// The account's profile from its newest observation.
    pub fn account(&self) -> Result<Option<Account>, Error> {
        Ok(self
            .conn
            .query_row(
                "SELECT username, given_name, family_name, bio_text, bio_emoji, avatar_url, observed_at_ms, snapshot
                 FROM owner_account WHERE id = 1",
                [],
                |r| {
                    Ok(Account {
                        username: r.get(0)?,
                        given_name: r.get(1)?,
                        family_name: r.get(2)?,
                        bio_text: r.get(3)?,
                        bio_emoji: r.get(4)?,
                        avatar_url: r.get(5)?,
                        observed_at_ms: r.get(6)?,
                        snapshot: r.get(7)?,
                    })
                },
            )
            .optional()?)
    }

    /// Every backup's `BackupInfo`, oldest first.
    pub fn backups(&self) -> Result<Vec<BackupInfo>, Error> {
        let mut st = self.conn.prepare(
            "SELECT snapshot, version, backup_time_ms FROM owner_backup_info ORDER BY backup_time_ms, snapshot",
        )?;
        let rows = st.query_map([], |r| {
            Ok(BackupInfo {
                snapshot: r.get(0)?,
                version: r.get(1)?,
                backup_time_ms: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

/// What redacting one message takes, from this copy's verified entries. A
/// message is every message of its chat and author sent at its time: what a
/// redaction note names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionPlan {
    /// Every observation of the message and the media entries of its
    /// attachments: position and record hash.
    pub entries: Vec<(Position, [u8; 128])>,
    /// The blobs of those media entries.
    pub blob_ids: Vec<[u8; 16]>,
    /// Signal's plaintext hash of each of their files, for the sealed note.
    pub file_hashes: Vec<[u8; 32]>,
    /// The observations' identities, for the sealed note.
    pub identities: Vec<Vec<u8>>,
    /// Every identifier the copy knows for the chat and for the author, in
    /// stable-id text form, each list holding the id itself first.
    pub chat_ids: Vec<String>,
    pub author_ids: Vec<String>,
    /// Attachments left out because another message names the same file.
    pub shared_media: usize,
}

fn position(r: &rusqlite::Row<'_>, from: usize) -> rusqlite::Result<(Position, [u8; 128])> {
    let device: Vec<u8> = r.get(from)?;
    let hash: Vec<u8> = r.get(from + 4)?;
    let bad =
        || rusqlite::Error::InvalidColumnType(from, "position".into(), rusqlite::types::Type::Blob);
    Ok((
        Position {
            device: device.try_into().map_err(|_| bad())?,
            generation: r.get(from + 1)?,
            epoch: r.get(from + 2)?,
            seq: r.get(from + 3)?,
        },
        hash.try_into().map_err(|_| bad())?,
    ))
}

impl Owner<'_> {
    /// The plan for redacting the message `(chat, author, sent_ms)`, keys as
    /// the `messages` view shows them; `None` if the copy holds no
    /// observation of it. A file another message also names stays.
    pub fn redaction_plan(
        &self,
        chat: &str,
        author: &str,
        sent_ms: i64,
    ) -> Result<Option<RedactionPlan>, Error> {
        let Ok(sent) = u64::try_from(sent_ms) else {
            return Ok(None);
        };
        // the key of ordinal 0, and every other ordinal's below it
        let key = crate::apply::message_key(chat, author, sent, 0);
        let mut st = self.conn.prepare(
            "SELECT o.device, o.generation, o.epoch, o.seq, e.record_hash, o.identity
             FROM observations o JOIN entries e USING (device, generation, epoch, seq)
             WHERE o.object = 'message'
               AND (o.object_key = ?1 OR substr(o.object_key, 1, length(?1) + 1) = ?1 || char(10))
             ORDER BY o.device, o.generation, o.epoch, o.seq",
        )?;
        let mut entries = Vec::new();
        let mut identities = Vec::new();
        for row in st.query_map([&key], |r| Ok((position(r, 0)?, r.get::<_, Vec<u8>>(5)?)))? {
            let (p, identity) = row?;
            entries.push(p);
            identities.push(identity);
        }
        if entries.is_empty() {
            return Ok(None);
        }
        let media = "FROM t_messages m JOIN t_attachments a ON a.message = m.id
             JOIN t_media x ON x.plaintext_hash = a.plaintext_hash
             JOIN entries e ON (e.device, e.generation, e.epoch, e.seq) = (x.device, x.generation, x.epoch, x.seq)
             WHERE m.chat = ?1 AND m.author = ?2 AND m.sent_ms = ?3";
        let shared =
            "EXISTS (SELECT 1 FROM t_attachments a2 JOIN t_messages m2 ON m2.id = a2.message
             WHERE a2.plaintext_hash = a.plaintext_hash
               AND (m2.chat, m2.author, m2.sent_ms) != (m.chat, m.author, m.sent_ms))";
        let mut st = self.conn.prepare(&format!(
            "SELECT DISTINCT x.device, x.generation, x.epoch, x.seq, e.record_hash, x.blob_id, x.plaintext_hash
             {media} AND NOT {shared}"
        ))?;
        let (mut blob_ids, mut file_hashes) = (Vec::new(), Vec::new());
        for row in st.query_map(params![chat, author, sent_ms], |r| {
            Ok((
                position(r, 0)?,
                r.get::<_, Vec<u8>>(5)?,
                r.get::<_, Vec<u8>>(6)?,
            ))
        })? {
            let (p, blob, hash) = row?;
            entries.push(p);
            if let Ok(b) = <[u8; 16]>::try_from(blob) {
                if !blob_ids.contains(&b) {
                    blob_ids.push(b);
                }
            }
            if let Ok(h) = <[u8; 32]>::try_from(hash) {
                if !file_hashes.contains(&h) {
                    file_hashes.push(h);
                }
            }
        }
        let shared_media: i64 = self.conn.query_row(
            &format!("SELECT count(DISTINCT a.idx) {media} AND {shared}"),
            params![chat, author, sent_ms],
            |r| r.get(0),
        )?;
        let ids = |who: &str| -> Result<Vec<String>, Error> {
            let mut st = self.conn.prepare(
                "SELECT identifier FROM i_identifiers WHERE recipient = ?1 AND identifier != ?1
                 ORDER BY identifier",
            )?;
            let mut out = vec![who.to_owned()];
            for row in st.query_map([who], |r| r.get::<_, String>(0))? {
                out.push(row?);
            }
            Ok(out)
        };
        Ok(Some(RedactionPlan {
            entries,
            blob_ids,
            file_hashes,
            identities,
            chat_ids: ids(chat)?,
            author_ids: ids(author)?,
            shared_media: shared_media as usize,
        }))
    }
}
