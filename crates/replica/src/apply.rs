//! Applying verified entries, redactions, seals and retractions. What the
//! importer asks is written in both profiles from the entry as it arrives;
//! a full copy also stores every entry as received and derives rows per
//! object (a person, a chat, a message) from all of its observations, so the
//! result does not depend on the order entries arrive in, and applying
//! anything twice changes nothing.

use std::collections::BTreeSet;

use inkluse_core::keys::DeviceId;
use inkluse_core::proto::{self, Entry, Observation, entry};
use inkluse_core::record;
use inkluse_model::project::{self, MessageRow, Projection, Ref};
use inkluse_model::stable;
use prost::Message;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;

use crate::{Error, Position, Replica, Sealed, Update};

/// What one call to [`Replica::apply`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Applied {
    /// Entries stored for the first time.
    pub new: u64,
    /// Entries the replica already held.
    pub known: u64,
    /// Entries already held whose class rose from ed25519 to full.
    pub upgraded: u64,
    /// Entries left out because a redaction names their position.
    pub redacted: u64,
    /// Entries deleted by a redaction in this call.
    pub retracted: u64,
    /// Entries that did not open.
    pub unreadable: u64,
    /// Entries deleted because their stream stopped counting after a
    /// position ([`Update::Retract`]).
    pub withdrawn: u64,
}

impl std::ops::AddAssign for Applied {
    fn add_assign(&mut self, o: Applied) {
        self.new += o.new;
        self.known += o.known;
        self.upgraded += o.upgraded;
        self.redacted += o.redacted;
        self.retracted += o.retracted;
        self.unreadable += o.unreadable;
        self.withdrawn += o.withdrawn;
    }
}

type Object = (&'static str, String);

/// The object key of a message: chat, author, sent time, and the ordinal
/// when it is not 0.
pub(crate) fn message_key(chat: &str, author: &str, sent_ms: u64, ordinal: u32) -> String {
    match ordinal {
        0 => format!("{chat}\n{author}\n{sent_ms}"),
        n => format!("{chat}\n{author}\n{sent_ms}\n{n}"),
    }
}

/// The object an observation's rows belong to.
fn object_of(p: &Projection, o: &Observation) -> Object {
    let id = || stable::hex(&o.identity);
    match p {
        Projection::BackupInfo(_) => ("backup_info", id()),
        Projection::Account(_) => ("account", "account".to_owned()),
        Projection::Recipient(r) => ("recipient", r.id.key()),
        Projection::Chat(c) => ("chat", c.id.key()),
        Projection::Message(m) => (
            "message",
            message_key(&m.chat.key(), &m.author.key(), m.sent_ms, m.ordinal),
        ),
        Projection::Other(_) | Projection::Empty => ("other", id()),
    }
}

fn pos_params(p: &Position) -> (Vec<u8>, u32, u32, u32) {
    (p.device.to_vec(), p.generation, p.epoch, p.seq)
}

/// Whether a redaction note names the message `(?1 chat, ?2 author, ?3 sent
/// time)`: by sent time, and by any identifier known for chat and author.
pub(crate) const SUPPRESSED: &str = "SELECT EXISTS (SELECT 1 FROM suppressed_messages s WHERE s.sent_ms = ?3
    AND (s.chat = ?1 OR s.chat IN (SELECT identifier FROM i_identifiers WHERE recipient = ?1))
    AND (s.author = ?2 OR s.author IN (SELECT identifier FROM i_identifiers WHERE recipient = ?2)))";

/// Deletes every message a note suppresses, by the rule of [`SUPPRESSED`].
fn purge_suppressed(tx: &Transaction<'_>) -> Result<(), Error> {
    let ids: Vec<i64> = {
        let mut st = tx.prepare(
            "SELECT DISTINCT m.id FROM suppressed_messages s JOIN t_messages m ON m.sent_ms = s.sent_ms
             WHERE (m.chat = s.chat OR s.chat IN (SELECT identifier FROM i_identifiers WHERE recipient = m.chat))
               AND (m.author = s.author OR s.author IN (SELECT identifier FROM i_identifiers WHERE recipient = m.author))",
        )?;
        st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
    };
    for id in ids {
        delete_message_rows(tx, id)?;
        tx.execute("DELETE FROM t_messages WHERE id = ?1", [id])?;
    }
    Ok(())
}

const AT: &str = "device = ?1 AND generation = ?2 AND epoch = ?3 AND seq = ?4";

/// The tables holding rows of one entry by its position.
fn by_position(full: bool) -> &'static [&'static str] {
    if full {
        &["observations", "t_media", "t_import_reports", "unreadable"]
    } else {
        &["observations", "t_media", "unreadable"]
    }
}

/// The tables carrying an entry's signature class beside the entry.
fn classed(full: bool) -> &'static [&'static str] {
    if full {
        &["t_media", "t_import_reports"]
    } else {
        &["t_media"]
    }
}

impl Replica {
    /// Applies `updates` and stores `state` (caller-owned values such as a sync
    /// cursor) in one transaction: all of it lands, or none.
    pub fn apply(&mut self, updates: &[Update], state: &[(&str, &[u8])]) -> Result<Applied, Error> {
        let full = self.profile == crate::Profile::Full;
        let tx = self.conn.transaction()?;
        let mut done = Applied::default();
        let mut dirty: BTreeSet<Object> = BTreeSet::new();
        for u in updates {
            match u {
                Update::Entry {
                    position,
                    record_hash,
                    sealed,
                    entry,
                } => apply_entry(
                    &tx,
                    full,
                    position,
                    record_hash,
                    *sealed,
                    entry,
                    &mut done,
                    &mut dirty,
                )?,
                Update::Unreadable {
                    position,
                    record_hash,
                } => {
                    let (d, g, e, s) = pos_params(position);
                    if tx.execute(
                        "INSERT OR IGNORE INTO unreadable VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![d, g, e, s, &record_hash[..]],
                    )? > 0
                    {
                        done.unreadable += 1;
                    }
                }
                Update::Redaction { statement, note } => {
                    apply_redaction(&tx, full, statement, note.as_ref(), &mut done, &mut dirty)?
                }
                Update::Seal { device, through } => {
                    apply_seal(&tx, full, device, through, &mut done, &mut dirty)?
                }
                Update::Retract { device, after } => {
                    apply_retract(&tx, full, device, after.as_ref(), &mut done, &mut dirty)?
                }
            }
        }
        if full {
            for (object, key) in &dirty {
                recompute(&tx, object, key)?;
            }
            // A recipient that gained an identifier, or a new note, can
            // suppress messages applied earlier.
            if dirty.iter().any(|(o, _)| *o == "recipient")
                || updates
                    .iter()
                    .any(|u| matches!(u, Update::Redaction { note: Some(_), .. }))
            {
                purge_suppressed(&tx)?;
            }
        }
        for (k, v) in state {
            tx.execute(
                "INSERT INTO state VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![k, v],
            )?;
        }
        tx.commit()?;
        Ok(done)
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_entry(
    tx: &Transaction<'_>,
    full: bool,
    position: &Position,
    record_hash: &[u8; 128],
    sealed: Sealed,
    bytes: &[u8],
    done: &mut Applied,
    dirty: &mut BTreeSet<Object>,
) -> Result<(), Error> {
    let (d, g, e, s) = pos_params(position);
    let redacted: bool = tx.query_row(
        &format!("SELECT EXISTS (SELECT 1 FROM redacted WHERE {AT})"),
        params![d, g, e, s],
        |r| r.get(0),
    )?;
    if redacted {
        done.redacted += 1;
        return Ok(());
    }
    let existing: Option<(Vec<u8>, String)> = tx
        .query_row(
            &format!("SELECT record_hash, sealed FROM entries WHERE {AT}"),
            params![d, g, e, s],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((rh, class)) = existing {
        if rh != record_hash[..] {
            return Err(Error::Conflict(*position));
        }
        done.known += 1;
        if sealed == Sealed::Full && class != Sealed::Full.as_str() {
            done.upgraded += 1;
            tx.execute(
                &format!("UPDATE entries SET sealed = ?5 WHERE {AT}"),
                params![d, g, e, s, Sealed::Full.as_str()],
            )?;
            for table in classed(full) {
                tx.execute(
                    &format!("UPDATE {table} SET sealed = ?5 WHERE {AT}"),
                    params![d, g, e, s, Sealed::Full.as_str()],
                )?;
            }
            dirty_at(tx, position, dirty)?;
        }
        return Ok(());
    }
    let entry: Entry =
        inkluse_core::decode_canonical(bytes, "entry").map_err(|_| Error::BadEntry(*position))?;
    let kind = match &entry.kind {
        Some(entry::Kind::Observation(_)) => "observation",
        Some(entry::Kind::Media(_)) => "media",
        Some(entry::Kind::ImportReport(_)) => "import_report",
        None => "unknown",
    };
    tx.execute(
        "INSERT INTO entries VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            d,
            g,
            e,
            s,
            &record_hash[..],
            sealed.as_str(),
            kind,
            full.then_some(bytes)
        ],
    )?;
    done.new += 1;
    match entry.kind {
        Some(entry::Kind::Observation(o)) => {
            let projection = project::project(&o).ok();
            let (object, key) = match &projection {
                Some(p) => object_of(p, &o),
                None => ("unprojectable", stable::hex(&o.identity)),
            };
            let message = match &projection {
                Some(Projection::Message(m)) => Some(m.key()),
                _ => None,
            };
            let id: i64 = tx.query_row(
                "INSERT INTO observations (device, generation, epoch, seq, identity, object, object_key, message, observed_at_ms, snapshot)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) RETURNING id",
                params![
                    d,
                    g,
                    e,
                    s,
                    o.identity.as_ref(),
                    object,
                    key,
                    message.as_ref().map(|m| &m[..]),
                    o.observed_at_ms,
                    o.snapshot
                ],
                |r| r.get(0),
            )?;
            if let Some(Projection::Recipient(r)) = &projection {
                if let Ref::Stable(_) = &r.id {
                    for identifier in identifiers(r) {
                        tx.execute(
                            "INSERT OR IGNORE INTO observation_identifiers VALUES (?1, ?2, ?3)",
                            params![id, key, identifier],
                        )?;
                    }
                }
            }
            dirty.insert((object, key));
        }
        Some(entry::Kind::Media(m)) => {
            let Some(blob) = m.blob else { return Ok(()) };
            let gone: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM redacted_blobs WHERE blob_id = ?1)
                     OR EXISTS (SELECT 1 FROM suppressed_files WHERE plaintext_hash = ?2)",
                params![blob.id.as_ref(), m.signal_plaintext_hash.as_ref()],
                |r| r.get(0),
            )?;
            if !gone {
                tx.execute(
                    "INSERT INTO t_media VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                    params![
                        d,
                        g,
                        e,
                        s,
                        m.signal_plaintext_hash.as_ref(),
                        m.signal_media_name,
                        blob.id.as_ref(),
                        full.then(|| blob.encode_to_vec()),
                        Some(m.mime_type).filter(|x| full && !x.is_empty()),
                        Some(m.file_name).filter(|x| full && !x.is_empty()),
                        blob.size as i64,
                        !m.thumbnail.is_empty(),
                        m.observed_at_ms,
                        sealed.as_str()
                    ],
                )?;
            }
        }
        Some(entry::Kind::ImportReport(r)) if full => {
            let chats: Vec<serde_json::Value> = r
                .chats
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "chat": c.chat.as_ref().map(stable::text),
                        "messages": c.messages,
                        "first_sent_ms": c.first_sent_ms,
                        "last_sent_ms": c.last_sent_ms,
                        "timed_messages": c.timed_messages,
                        "skipped_by_policy": c.skipped_by_policy,
                    })
                })
                .collect();
            let skipped: Vec<serde_json::Value> = r
                .skipped
                .iter()
                .map(|k| serde_json::json!({"what": k.what, "reason": k.reason, "count": k.count}))
                .collect();
            tx.execute(
                "INSERT INTO t_import_reports VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
                params![
                    d,
                    g,
                    e,
                    s,
                    r.snapshot,
                    r.started_at_ms,
                    r.finished_at_ms,
                    r.snapshot_created_at_ms,
                    r.observations_written as i64,
                    r.observations_known as i64,
                    r.media_written as i64,
                    r.media_referenced as i64,
                    r.media_missing as i64,
                    r.dry_run,
                    serde_json::Value::from(chats).to_string(),
                    serde_json::Value::from(skipped).to_string(),
                    sealed.as_str()
                ],
            )?;
        }
        Some(entry::Kind::ImportReport(_)) | None => {}
    }
    Ok(())
}

/// Every identifier a recipient's observation names, in stable-id text
/// form, its own stable id first.
fn identifiers(r: &project::RecipientRow) -> Vec<String> {
    let mut out = vec![r.id.key()];
    out.extend(r.aci.as_ref().map(|v| format!("aci:{v}")));
    out.extend(r.pni.as_ref().map(|v| format!("pni:{v}")));
    out.extend(r.e164.as_ref().map(|v| format!("e164:{v}")));
    out.extend(r.username.as_ref().map(|v| format!("username:{v}")));
    out
}

/// Marks the objects of the observation at `position` for recomputation.
fn dirty_at(
    tx: &Transaction<'_>,
    position: &Position,
    dirty: &mut BTreeSet<Object>,
) -> Result<(), Error> {
    let (d, g, e, s) = pos_params(position);
    let mut st = tx.prepare(&format!(
        "SELECT object, object_key FROM observations WHERE {AT}"
    ))?;
    let rows = st.query_map(params![d, g, e, s], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (object, key) = row?;
        dirty.insert((static_object(&object), key));
    }
    Ok(())
}

fn static_object(o: &str) -> &'static str {
    match o {
        "backup_info" => "backup_info",
        "account" => "account",
        "recipient" => "recipient",
        "chat" => "chat",
        "message" => "message",
        "unprojectable" => "unprojectable",
        _ => "other",
    }
}

/// Marks the objects of every observation of `device` whose position
/// satisfies `range` (over `?2, ?3, ?4`) for recomputation.
fn dirty_in(
    tx: &Transaction<'_>,
    range: &str,
    device: &[u8],
    (g, e, s): (i64, i64, i64),
    dirty: &mut BTreeSet<Object>,
) -> Result<(), Error> {
    let mut st = tx.prepare(&format!(
        "SELECT object, object_key FROM observations WHERE device = ?1 AND {range}"
    ))?;
    let rows = st.query_map(params![device, g, e, s], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (object, key) = row?;
        dirty.insert((static_object(&object), key));
    }
    Ok(())
}

fn apply_seal(
    tx: &Transaction<'_>,
    full: bool,
    device: &DeviceId,
    through: &record::Position,
    done: &mut Applied,
    dirty: &mut BTreeSet<Object>,
) -> Result<(), Error> {
    let at = (
        i64::from(through.generation),
        i64::from(through.epoch),
        i64::from(through.seq),
    );
    let range = "(generation, epoch, seq) <= (?2, ?3, ?4)";
    let class = Sealed::Full.as_str();
    dirty_in(tx, range, device, at, dirty)?;
    done.upgraded += tx.execute(
        &format!("UPDATE entries SET sealed = ?5 WHERE device = ?1 AND {range} AND sealed != ?5"),
        params![&device[..], at.0, at.1, at.2, class],
    )? as u64;
    for table in classed(full) {
        tx.execute(
            &format!("UPDATE {table} SET sealed = ?5 WHERE device = ?1 AND {range}"),
            params![&device[..], at.0, at.1, at.2, class],
        )?;
    }
    Ok(())
}

fn apply_retract(
    tx: &Transaction<'_>,
    full: bool,
    device: &DeviceId,
    after: Option<&record::Position>,
    done: &mut Applied,
    dirty: &mut BTreeSet<Object>,
) -> Result<(), Error> {
    // Position numbers are unsigned: (-1, -1, -1) is before every one.
    let at = after.map_or((-1, -1, -1), |p| {
        (
            i64::from(p.generation),
            i64::from(p.epoch),
            i64::from(p.seq),
        )
    });
    let range = "(generation, epoch, seq) > (?2, ?3, ?4)";
    dirty_in(tx, range, device, at, dirty)?;
    for table in by_position(full) {
        tx.execute(
            &format!("DELETE FROM {table} WHERE device = ?1 AND {range}"),
            params![&device[..], at.0, at.1, at.2],
        )?;
    }
    done.withdrawn += tx.execute(
        &format!("DELETE FROM entries WHERE device = ?1 AND {range}"),
        params![&device[..], at.0, at.1, at.2],
    )? as u64;
    Ok(())
}

fn apply_redaction(
    tx: &Transaction<'_>,
    full: bool,
    st: &proto::Redaction,
    note: Option<&proto::RedactionNote>,
    done: &mut Applied,
    dirty: &mut BTreeSet<Object>,
) -> Result<(), Error> {
    for t in &st.targets {
        let Ok(device) = <[u8; 16]>::try_from(t.device.as_ref()) else {
            return Err(Error::Invalid("redaction target device"));
        };
        let p = Position {
            device,
            generation: t.r#gen,
            epoch: t.epoch,
            seq: t.seq,
        };
        let (d, g, e, s) = pos_params(&p);
        tx.execute(
            "INSERT OR IGNORE INTO redacted VALUES (?1, ?2, ?3, ?4, ?5)",
            params![d, g, e, s, t.body_hash.as_ref()],
        )?;
        dirty_at(tx, &p, dirty)?;
        for table in by_position(full) {
            tx.execute(
                &format!("DELETE FROM {table} WHERE {AT}"),
                params![d, g, e, s],
            )?;
        }
        done.retracted += tx.execute(
            &format!("DELETE FROM entries WHERE {AT}"),
            params![d, g, e, s],
        )? as u64;
    }
    for b in &st.blob_ids {
        tx.execute(
            "INSERT OR IGNORE INTO redacted_blobs VALUES (?1)",
            [b.as_ref()],
        )?;
        tx.execute("DELETE FROM t_media WHERE blob_id = ?1", [b.as_ref()])?;
    }
    if let Some(n) = note {
        for id in &n.identities {
            tx.execute(
                "INSERT OR IGNORE INTO suppressed_identities VALUES (?1)",
                [id.as_ref()],
            )?;
            let mut q =
                tx.prepare("SELECT object, object_key FROM observations WHERE identity = ?1")?;
            let rows = q.query_map([id.as_ref()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (object, key) = row?;
                dirty.insert((static_object(&object), key));
            }
        }
        for m in &n.messages {
            let (Some(chat), Some(author)) = (&m.chat, &m.author) else {
                continue;
            };
            let (chat, author) = (stable::text(chat), stable::text(author));
            tx.execute(
                "INSERT OR IGNORE INTO suppressed_messages VALUES (?1, ?2, ?3)",
                params![chat, author, m.sent_time_ms],
            )?;
            // Messages of the same time with another ordinal go in
            // purge_suppressed, which a note always runs.
            if let Ok(sent) = u64::try_from(m.sent_time_ms) {
                dirty.insert(("message", message_key(&chat, &author, sent, 0)));
            }
        }
        for h in &n.file_hashes {
            tx.execute(
                "INSERT OR IGNORE INTO suppressed_files VALUES (?1)",
                [h.as_ref()],
            )?;
            tx.execute(
                "DELETE FROM t_media WHERE plaintext_hash = ?1",
                [h.as_ref()],
            )?;
        }
    }
    Ok(())
}

/// One observation of an object, decoded.
struct Seen {
    order: (i64, String, Vec<u8>),
    sealed: String,
    projection: Projection,
}

fn observations_of(tx: &Transaction<'_>, object: &str, key: &str) -> Result<Vec<Seen>, Error> {
    let mut st = tx.prepare(
        "SELECT o.observed_at_ms, o.snapshot, o.identity, e.entry, e.sealed
         FROM observations o JOIN entries e
           ON e.device = o.device AND e.generation = o.generation AND e.epoch = o.epoch AND e.seq = o.seq
         WHERE o.object = ?1 AND o.object_key = ?2
           AND o.identity NOT IN (SELECT identity FROM suppressed_identities)",
    )?;
    let rows = st.query_map(params![object, key], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Vec<u8>>(2)?,
            r.get::<_, Vec<u8>>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (at, snapshot, identity, bytes, sealed) = row?;
        let Ok(Entry {
            kind: Some(entry::Kind::Observation(o)),
        }) = Entry::decode(bytes.as_slice())
        else {
            continue;
        };
        let Ok(projection) = project::project(&o) else {
            continue;
        };
        out.push(Seen {
            order: (at, snapshot, identity),
            sealed,
            projection,
        });
    }
    out.sort_by(|a, b| a.order.cmp(&b.order));
    Ok(out)
}

/// Derives the rows of one object from all of its observations: the newest
/// observation wins, ordered by observation time, snapshot name, identity.
fn recompute(tx: &Transaction<'_>, object: &str, key: &str) -> Result<(), Error> {
    let seen = observations_of(tx, object, key)?;
    match object {
        "recipient" => recompute_recipient(tx, key, &seen),
        "chat" => {
            tx.execute("DELETE FROM t_chat_state WHERE id = ?1", [key])?;
            if let Some((Projection::Chat(c), sealed)) =
                seen.last().map(|s| (&s.projection, &s.sealed))
            {
                tx.execute(
                    "INSERT INTO t_chat_state VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        key,
                        c.recipient.key(),
                        c.archived,
                        c.pinned_order,
                        c.expiration_timer_ms.map(|v| v as i64),
                        c.mute_until_ms.map(|v| v.min(i64::MAX as u64) as i64),
                        c.marked_unread,
                        sealed
                    ],
                )?;
            }
            Ok(())
        }
        "message" => recompute_message(tx, key, &seen),
        "account" => {
            tx.execute("DELETE FROM owner_account", [])?;
            if let Some((Projection::Account(a), s)) = seen.last().map(|s| (&s.projection, s)) {
                tx.execute(
                    "INSERT INTO owner_account VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        a.username,
                        a.given_name,
                        a.family_name,
                        a.bio_text,
                        a.bio_emoji,
                        a.avatar_url,
                        s.order.0,
                        s.order.1
                    ],
                )?;
            }
            Ok(())
        }
        "backup_info" => {
            tx.execute("DELETE FROM owner_backup_info WHERE key = ?1", [key])?;
            if let Some((Projection::BackupInfo(b), s)) = seen.last().map(|s| (&s.projection, s)) {
                tx.execute(
                    "INSERT INTO owner_backup_info VALUES (?1, ?2, ?3, ?4)",
                    params![key, s.order.1, b.version as i64, b.backup_time_ms as i64],
                )?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn recompute_recipient(tx: &Transaction<'_>, key: &str, seen: &[Seen]) -> Result<(), Error> {
    tx.execute("DELETE FROM t_recipients WHERE id = ?1", [key])?;
    tx.execute("DELETE FROM t_members WHERE chat = ?1", [key])?;
    let Some(last) = seen.last() else {
        return Ok(());
    };
    let Projection::Recipient(r) = &last.projection else {
        return Ok(());
    };
    let Ref::Stable(stable_id) = &r.id else {
        return Ok(());
    };
    let first_seen = seen.iter().map(|s| s.order.0).min().unwrap_or(last.order.0);
    tx.execute(
        "INSERT INTO t_recipients VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)",
        params![
            key,
            stable_id.encode_to_vec(),
            r.kind,
            r.aci,
            r.pni,
            r.e164,
            r.username,
            r.display_name,
            r.profile_given_name,
            r.profile_family_name,
            r.system_given_name,
            r.system_family_name,
            r.system_nickname,
            r.nickname_given,
            r.nickname_family,
            r.note,
            r.blocked,
            r.visibility,
            r.profile_sharing,
            r.whitelisted,
            r.registered,
            r.title,
            r.description,
            first_seen,
            last.sealed
        ],
    )?;
    for m in &r.members {
        tx.execute(
            "INSERT OR IGNORE INTO t_members VALUES (?1, ?2, ?3)",
            params![key, m.person, m.role],
        )?;
    }
    for m in &r.list_members {
        tx.execute(
            "INSERT OR IGNORE INTO t_members VALUES (?1, ?2, 'list_member')",
            params![key, m.key()],
        )?;
    }
    Ok(())
}

fn delete_message_rows(tx: &Transaction<'_>, id: i64) -> Result<(), Error> {
    for table in ["t_revisions", "t_reactions", "t_attachments", "t_receipts"] {
        tx.execute(&format!("DELETE FROM {table} WHERE message = ?1"), [id])?;
    }
    tx.execute("DELETE FROM fts_words WHERE rowid = ?1", [id])?;
    tx.execute("DELETE FROM fts_trigram WHERE rowid = ?1", [id])?;
    Ok(())
}

fn as_message(s: &Seen) -> Option<&MessageRow> {
    match &s.projection {
        Projection::Message(m) => Some(m),
        _ => None,
    }
}

fn recompute_message(tx: &Transaction<'_>, key: &str, seen: &[Seen]) -> Result<(), Error> {
    let mut parts = key.splitn(4, '\n');
    let (chat, author) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    let mut number = || parts.next().and_then(|s| s.parse::<i64>().ok());
    let (sent, ordinal) = (number().unwrap_or(-1), number().unwrap_or(0));
    let existing: Option<i64> = tx
        .query_row(
            "SELECT id FROM t_messages WHERE chat = ?1 AND author = ?2 AND sent_ms = ?3 AND ordinal = ?4",
            params![chat, author, sent, ordinal],
            |r| r.get(0),
        )
        .optional()?;
    let suppressed: bool = tx.query_row(SUPPRESSED, params![chat, author, sent], |r| r.get(0))?;
    let newest = seen.iter().rev().find_map(as_message);
    let (Some(newest), false) = (newest, suppressed) else {
        if let Some(id) = existing {
            delete_message_rows(tx, id)?;
            tx.execute("DELETE FROM t_messages WHERE id = ?1", [id])?;
        }
        return Ok(());
    };
    // Deleted for everyone after it was archived: show the last text archived.
    let deleted = match newest.kind {
        "deleted_by_sender" => Some("sender"),
        "deleted_by_admin" => Some("admin"),
        _ => None,
    };
    let source = seen
        .iter()
        .rev()
        .find(|s| {
            as_message(s).is_some_and(|m| {
                deleted.is_none() || !matches!(m.kind, "deleted_by_sender" | "deleted_by_admin")
            })
        })
        .or_else(|| seen.iter().rev().find(|s| as_message(s).is_some()))
        .expect("newest exists");
    let m = as_message(source).expect("a message");
    let expires_at = match (m.expire_start_ms, m.expires_in_ms) {
        (Some(start), Some(len)) if start > 0 && len > 0 => {
            Some(start.saturating_add(len).min(i64::MAX as u64) as i64)
        }
        _ => None,
    };
    let quote = m.quote.as_ref();
    let id: i64 = tx.query_row(
        "INSERT INTO t_messages (chat, author, sent_ms, date_sent_ms, received_ms, server_sent_ms, direction, kind,
             update_kind, body, details, quote_target_sent_ms, quote_author, quote_text, expires_in_ms, expire_start_ms,
             expires_at_ms, sms, pinned, has_long_text, edited, deleted, sealed, ordinal)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)
         ON CONFLICT (chat, author, sent_ms, ordinal) DO UPDATE SET
             date_sent_ms = excluded.date_sent_ms, received_ms = excluded.received_ms,
             server_sent_ms = excluded.server_sent_ms, direction = excluded.direction, kind = excluded.kind,
             update_kind = excluded.update_kind, body = excluded.body, details = excluded.details,
             quote_target_sent_ms = excluded.quote_target_sent_ms, quote_author = excluded.quote_author,
             quote_text = excluded.quote_text, expires_in_ms = excluded.expires_in_ms,
             expire_start_ms = excluded.expire_start_ms, expires_at_ms = excluded.expires_at_ms,
             sms = excluded.sms, pinned = excluded.pinned, has_long_text = excluded.has_long_text,
             edited = excluded.edited, deleted = excluded.deleted, sealed = excluded.sealed
         RETURNING id",
        params![
            chat,
            author,
            sent,
            m.date_sent_ms as i64,
            m.received_ms.map(|v| v as i64),
            m.server_sent_ms.map(|v| v as i64),
            m.direction,
            m.kind,
            m.update_kind,
            m.body,
            m.details.as_ref().map(|d| d.to_string()),
            quote.and_then(|q| q.target_sent_ms).map(|v| v as i64),
            quote.map(|q| q.author.key()),
            quote.and_then(|q| q.text.clone()),
            m.expires_in_ms.map(|v| v as i64),
            m.expire_start_ms.map(|v| v as i64),
            expires_at,
            m.sms,
            newest.pinned,
            m.has_long_text,
            !m.revisions.is_empty(),
            deleted,
            source.sealed,
            ordinal
        ],
        |r| r.get(0),
    )?;
    delete_message_rows(tx, id)?;
    for (i, r) in m.revisions.iter().enumerate() {
        tx.execute(
            "INSERT INTO t_revisions VALUES (?1, ?2, ?3, ?4)",
            params![id, i as i64, r.sent_ms as i64, r.body],
        )?;
    }
    for (i, r) in newest.reactions.iter().enumerate() {
        tx.execute(
            "INSERT INTO t_reactions VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, i as i64, r.author.key(), r.emoji, r.sent_ms as i64],
        )?;
    }
    for (i, a) in m.attachments.iter().enumerate() {
        tx.execute(
            "INSERT INTO t_attachments VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                id,
                i as i64,
                a.role,
                a.content_type,
                a.file_name,
                a.caption,
                a.size,
                a.width,
                a.height,
                a.duration_s.map(f64::from),
                a.plaintext_hash,
                a.downloaded
            ],
        )?;
    }
    for r in &newest.receipts {
        tx.execute(
            "INSERT OR REPLACE INTO t_receipts VALUES (?1, ?2, ?3, ?4)",
            params![id, r.recipient.key(), r.status, r.updated_ms as i64],
        )?;
    }
    let text = m.search_text();
    if !text.is_empty() {
        tx.execute(
            "INSERT INTO fts_words (rowid, text) VALUES (?1, ?2)",
            params![id, text],
        )?;
        tx.execute(
            "INSERT INTO fts_trigram (rowid, text) VALUES (?1, ?2)",
            params![id, text],
        )?;
    }
    Ok(())
}
