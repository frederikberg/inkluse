//! The query verbs: `search`, `read`, `stats`, and the chat and people lists.
//! All of them read the documented views on the seatbelted reader, so they
//! show exactly what `sql` may show and nothing of the owner-only class.

use rusqlite::types::Value;
use rusqlite::{OptionalExtension, Row, params_from_iter};
use serde::Serialize;

use inkluse_core::proto::BlobRef;
use prost::Message;

use crate::{Error, Replica};

/// Which messages a query may return. The default leaves out messages whose
/// disappearing timer ran out and messages deleted for everyone; a caller
/// that wants them says so.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    /// Only these chats (stable identifiers); empty means every chat.
    pub chats: Vec<String>,
    /// Never these chats, whatever `chats` says.
    pub exclude_chats: Vec<String>,
    /// Only messages by these authors; empty means everyone.
    pub authors: Vec<String>,
    /// Sent at or after, in ms since the epoch.
    pub since_ms: Option<i64>,
    /// Sent before, in ms since the epoch.
    pub until_ms: Option<i64>,
    pub include_expired: bool,
    pub include_deleted: bool,
}

impl Filter {
    /// Every message, expired and deleted ones included.
    pub fn everything() -> Self {
        Filter {
            include_expired: true,
            include_deleted: true,
            ..Filter::default()
        }
    }

    /// `AND …` conditions on the `messages` view aliased `m`, and their values.
    fn sql(&self, args: &mut Vec<Value>) -> String {
        let mut w = String::new();
        let list =
            |w: &mut String, column: &str, not: bool, items: &[String], args: &mut Vec<Value>| {
                if items.is_empty() {
                    return;
                }
                let marks = vec!["?"; items.len()].join(", ");
                w.push_str(&format!(
                    " AND m.{column} {}IN ({marks})",
                    if not { "NOT " } else { "" }
                ));
                args.extend(items.iter().cloned().map(Value::Text));
            };
        list(&mut w, "chat", false, &self.chats, args);
        list(&mut w, "chat", true, &self.exclude_chats, args);
        list(&mut w, "author", false, &self.authors, args);
        if let Some(s) = self.since_ms {
            w.push_str(" AND m.sent_ms >= ?");
            args.push(Value::Integer(s));
        }
        if let Some(u) = self.until_ms {
            w.push_str(" AND m.sent_ms < ?");
            args.push(Value::Integer(u));
        }
        if !self.include_expired {
            w.push_str(" AND NOT m.expired");
        }
        if !self.include_deleted {
            w.push_str(" AND m.deleted IS NULL");
        }
        w
    }
}

/// A blob as a media entry names it: id, ciphertext hash, sealed length.
pub type StoredBlob = ([u8; 16], [u8; 128], u64);

/// One message as the query verbs return it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MessageView {
    pub id: i64,
    pub chat: String,
    pub chat_title: String,
    pub author: String,
    pub author_name: String,
    pub sent_ms: i64,
    pub sent_at: String,
    pub edited_ms: Option<i64>,
    pub direction: String,
    pub kind: String,
    pub update_kind: Option<String>,
    /// Untrusted: whoever sent the message wrote it.
    pub body: Option<String>,
    pub details: Option<serde_json::Value>,
    pub quote_author: Option<String>,
    pub quote_text: Option<String>,
    pub expired: bool,
    pub deleted: Option<String>,
    pub attachments: i64,
    pub reactions: i64,
    pub sealed: String,
}

const MESSAGE_COLUMNS: &str = "m.id, m.chat, m.chat_title, m.author, m.author_name, m.sent_ms, m.sent_at,
    m.edited_ms, m.direction, m.kind, m.update_kind, m.body, m.details, m.quote_author, m.quote_text,
    m.expired, m.deleted, m.attachments, m.reactions, m.sealed";

fn message_view(r: &Row<'_>) -> rusqlite::Result<MessageView> {
    Ok(MessageView {
        id: r.get(0)?,
        chat: r.get(1)?,
        chat_title: r.get(2)?,
        author: r.get(3)?,
        author_name: r.get(4)?,
        sent_ms: r.get(5)?,
        sent_at: r.get(6)?,
        edited_ms: r.get(7)?,
        direction: r.get(8)?,
        kind: r.get(9)?,
        update_kind: r.get(10)?,
        body: r.get(11)?,
        details: r
            .get::<_, Option<String>>(12)?
            .and_then(|d| serde_json::from_str(&d).ok()),
        quote_author: r.get(13)?,
        quote_text: r.get(14)?,
        expired: r.get(15)?,
        deleted: r.get(16)?,
        attachments: r.get(17)?,
        reactions: r.get(18)?,
        sealed: r.get(19)?,
    })
}

/// A search result.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SearchHit {
    pub message: MessageView,
    /// The matching passage, matches in `[` `]`.
    pub snippet: Option<String>,
    /// `words`: every term starts a word; `substring`: found inside words.
    pub matched: &'static str,
}

/// The window [`Replica::read`] centres on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Around {
    Newest,
    Oldest,
    /// A message by `messages.id`.
    Message(i64),
    /// A time in ms since the epoch.
    Time(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    Total,
    Chat,
    Author,
    Kind,
    Year,
    Month,
    Day,
    /// `0` Sunday … `6` Saturday.
    Weekday,
    /// `00` … `23`.
    Hour,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatsQuery {
    pub group_by: GroupBy,
    pub filter: Filter,
    /// Calendar buckets are taken at this fixed offset from UTC.
    pub utc_offset_minutes: i32,
    /// At most this many rows; 0 means no limit.
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatRow {
    pub key: String,
    pub label: String,
    pub messages: i64,
    pub first_ms: i64,
    pub last_ms: i64,
    pub attachments: i64,
    pub reactions: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Stats {
    pub rows: Vec<StatRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChatSummary {
    pub id: String,
    pub kind: Option<String>,
    pub title: String,
    pub archived: bool,
    pub messages: i64,
    pub first_ms: Option<i64>,
    pub last_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PersonSummary {
    pub id: String,
    pub kind: String,
    pub display_name: String,
    pub e164: Option<String>,
    pub username: Option<String>,
    pub profile_name: Option<String>,
    pub system_name: Option<String>,
    pub nickname: Option<String>,
}

/// An FTS5 phrase holding `t` literally.
fn phrase(t: &str) -> String {
    format!("\"{}\"", t.replace('"', "\"\""))
}

impl Replica {
    /// Full-text search. Every whitespace-separated term must match: as the
    /// start of a word (`unicode61`, diacritics folded), or, for terms of
    /// three characters or more, anywhere inside a word (trigram), which
    /// finds parts of German compounds. Word matches rank first.
    pub fn search(
        &self,
        text: &str,
        filter: &Filter,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<SearchHit>, Error> {
        let terms: Vec<&str> = text.split_whitespace().collect();
        if terms.is_empty() {
            return Err(Error::Invalid("empty search"));
        }
        if limit == 0 {
            return Err(Error::Invalid("limit 0"));
        }
        let words = terms
            .iter()
            .map(|t| format!("{}*", phrase(t)))
            .collect::<Vec<_>>()
            .join(" AND ");
        let substring = terms.iter().all(|t| t.chars().count() >= 3).then(|| {
            terms
                .iter()
                .map(|t| phrase(t))
                .collect::<Vec<_>>()
                .join(" AND ")
        });
        let mut args = vec![Value::Text(words)];
        let mut hits = String::from(
            "SELECT rowid AS id, 0 AS tier, bm25(fts_words) AS score,
                    snippet(fts_words, 0, '[', ']', '…', 16) AS snip
             FROM fts_words WHERE fts_words MATCH ?",
        );
        if let Some(s) = substring {
            hits.push_str(
                " UNION ALL SELECT rowid, 1, bm25(fts_trigram), snippet(fts_trigram, 0, '[', ']', '…', 16)
                  FROM fts_trigram WHERE fts_trigram MATCH ?",
            );
            args.push(Value::Text(s));
        }
        let cond = filter.sql(&mut args);
        args.push(Value::Integer(i64::from(limit)));
        args.push(Value::Integer(i64::from(offset)));
        let sql = format!(
            "WITH hits AS ({hits}),
             best AS (SELECT id, tier, score, snip,
                      row_number() OVER (PARTITION BY id ORDER BY tier, score) AS n FROM hits)
             SELECT {MESSAGE_COLUMNS}, best.snip, best.tier
             FROM best JOIN messages m ON m.id = best.id
             WHERE best.n = 1 {cond}
             ORDER BY best.tier, best.score, m.sent_ms DESC
             LIMIT ? OFFSET ?"
        );
        let conn = self.reader()?;
        let mut st = conn.prepare(&sql)?;
        let rows = st.query_map(params_from_iter(args), |r| {
            Ok(SearchHit {
                message: message_view(r)?,
                snippet: r.get(20)?,
                matched: if r.get::<_, i64>(21)? == 0 {
                    "words"
                } else {
                    "substring"
                },
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// A window of one chat: up to `before` messages before the anchor and
    /// the anchor with up to `after` messages after it, oldest first. For
    /// `Newest` the window is the last `before` messages, for `Oldest` the
    /// first `after`.
    pub fn read(
        &self,
        chat: &str,
        around: Around,
        before: u32,
        after: u32,
        filter: &Filter,
    ) -> Result<Vec<MessageView>, Error> {
        let conn = self.reader()?;
        let mut f = filter.clone();
        f.chats = vec![chat.to_owned()];
        if filter.exclude_chats.iter().any(|c| c == chat)
            || (!filter.chats.is_empty() && !filter.chats.iter().any(|c| c == chat))
        {
            return Ok(vec![]);
        }
        let anchor: Option<(i64, i64)> = match around {
            Around::Newest => Some((i64::MAX, i64::MAX)),
            Around::Oldest => Some((i64::MIN, i64::MIN)),
            Around::Message(id) => conn
                .query_row(
                    "SELECT sent_ms, id FROM t_messages WHERE id = ?1 AND chat = ?2",
                    (id, chat),
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?,
            Around::Time(t) => Some((t, i64::MIN)),
        };
        let Some((at_ms, at_id)) = anchor else {
            return Ok(vec![]);
        };
        let page = |cmp: &str, order: &str, n: u32| -> Result<Vec<MessageView>, Error> {
            let mut args = Vec::new();
            let cond = f.sql(&mut args);
            args.extend([
                Value::Integer(at_ms),
                Value::Integer(at_id),
                Value::Integer(i64::from(n)),
            ]);
            let sql = format!(
                "SELECT {MESSAGE_COLUMNS} FROM messages m WHERE 1 {cond} AND (m.sent_ms, m.id) {cmp} (?, ?)
                 ORDER BY m.sent_ms {order}, m.id {order} LIMIT ?"
            );
            let mut st = conn.prepare(&sql)?;
            let rows = st.query_map(params_from_iter(args), message_view)?;
            Ok(rows.collect::<Result<_, _>>()?)
        };
        let mut out = page("<", "DESC", before)?;
        out.reverse();
        out.extend(page(
            ">=",
            "ASC",
            after.saturating_add(u32::from(matches!(around, Around::Message(_)))),
        )?);
        Ok(out)
    }

    /// Message counts grouped by chat, author, kind or calendar bucket.
    pub fn stats(&self, q: &StatsQuery) -> Result<Stats, Error> {
        let local = format!(
            "(m.sent_ms + {}) / 1000.0, 'unixepoch'",
            i64::from(q.utc_offset_minutes) * 60_000
        );
        let (key, label, order) = match q.group_by {
            GroupBy::Total => ("'total'".to_owned(), "'total'".to_owned(), "key"),
            GroupBy::Chat => ("m.chat".to_owned(), "max(m.chat_title)".to_owned(), "messages DESC, key"),
            GroupBy::Author => ("m.author".to_owned(), "max(m.author_name)".to_owned(), "messages DESC, key"),
            GroupBy::Kind => ("m.kind".to_owned(), "m.kind".to_owned(), "messages DESC, key"),
            GroupBy::Year => (format!("strftime('%Y', {local})"), "key".to_owned(), "key"),
            GroupBy::Month => (format!("strftime('%Y-%m', {local})"), "key".to_owned(), "key"),
            GroupBy::Day => (format!("strftime('%Y-%m-%d', {local})"), "key".to_owned(), "key"),
            GroupBy::Weekday => (
                format!("strftime('%w', {local})"),
                "CASE key WHEN '0' THEN 'Sunday' WHEN '1' THEN 'Monday' WHEN '2' THEN 'Tuesday'
                 WHEN '3' THEN 'Wednesday' WHEN '4' THEN 'Thursday' WHEN '5' THEN 'Friday' ELSE 'Saturday' END"
                    .to_owned(),
                "key",
            ),
            GroupBy::Hour => (format!("strftime('%H', {local})"), "key".to_owned(), "key"),
        };
        let mut args = Vec::new();
        let cond = q.filter.sql(&mut args);
        let limit = if q.limit == 0 { -1 } else { i64::from(q.limit) };
        args.push(Value::Integer(limit));
        let sql = format!(
            "SELECT key, {label} AS label, count(*) AS messages, min(m.sent_ms), max(m.sent_ms),
                    sum(m.attachments), sum(m.reactions)
             FROM (SELECT {key} AS key, * FROM messages m WHERE 1 {cond}) m
             GROUP BY key ORDER BY {order} LIMIT ?"
        );
        let conn = self.reader()?;
        let mut st = conn.prepare(&sql)?;
        let rows = st.query_map(params_from_iter(args), |r| {
            Ok(StatRow {
                key: r.get(0)?,
                label: r.get(1)?,
                messages: r.get(2)?,
                first_ms: r.get(3)?,
                last_ms: r.get(4)?,
                attachments: r.get(5)?,
                reactions: r.get(6)?,
            })
        })?;
        Ok(Stats {
            rows: rows.collect::<Result<_, _>>()?,
        })
    }

    /// Chats, most recent first, limited by the filter's chat lists.
    pub fn chats(&self, filter: &Filter) -> Result<Vec<ChatSummary>, Error> {
        let mut args = Vec::new();
        let mut cond = String::new();
        if !filter.chats.is_empty() {
            cond.push_str(&format!(
                " AND id IN ({})",
                vec!["?"; filter.chats.len()].join(", ")
            ));
            args.extend(filter.chats.iter().cloned().map(Value::Text));
        }
        if !filter.exclude_chats.is_empty() {
            cond.push_str(&format!(
                " AND id NOT IN ({})",
                vec!["?"; filter.exclude_chats.len()].join(", ")
            ));
            args.extend(filter.exclude_chats.iter().cloned().map(Value::Text));
        }
        let conn = self.reader()?;
        let mut st = conn.prepare(&format!(
            "SELECT id, kind, title, archived, messages, first_ms, last_ms FROM chats
             WHERE 1 {cond} ORDER BY last_ms DESC NULLS LAST, id"
        ))?;
        let rows = st.query_map(params_from_iter(args), |r| {
            Ok(ChatSummary {
                id: r.get(0)?,
                kind: r.get(1)?,
                title: r.get(2)?,
                archived: r.get(3)?,
                messages: r.get(4)?,
                first_ms: r.get(5)?,
                last_ms: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// People whose names, username or phone number contain `name`
    /// (case-insensitive for ASCII); every recipient when `name` is empty.
    pub fn people(&self, name: &str, limit: u32) -> Result<Vec<PersonSummary>, Error> {
        let like = format!(
            "%{}%",
            name.replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let conn = self.reader()?;
        let mut st = conn.prepare(
            "SELECT id, kind, display_name, e164, username, profile_name, system_name, nickname FROM people
             WHERE ?1 = '' OR display_name LIKE ?2 ESCAPE '\\' OR profile_name LIKE ?2 ESCAPE '\\'
                OR system_name LIKE ?2 ESCAPE '\\' OR nickname LIKE ?2 ESCAPE '\\'
                OR username LIKE ?2 ESCAPE '\\' OR e164 LIKE ?2 ESCAPE '\\' OR title LIKE ?2 ESCAPE '\\'
             ORDER BY display_name, id LIMIT ?3",
        )?;
        let rows = st.query_map((name, like, i64::from(limit)), |r| {
            Ok(PersonSummary {
                id: r.get(0)?,
                kind: r.get(1)?,
                display_name: r.get(2)?,
                e164: r.get(3)?,
                username: r.get(4)?,
                profile_name: r.get(5)?,
                system_name: r.get(6)?,
                nickname: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Every blob a media entry names, past the seatbelts: what checking the
    /// store's blobs needs.
    pub fn media_blobs(&self) -> Result<Vec<StoredBlob>, Error> {
        self.full()?;
        let mut st = self
            .conn
            .prepare("SELECT blob_ref FROM t_media GROUP BY blob_id ORDER BY blob_id")?;
        let refs = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for b in refs {
            let r = BlobRef::decode(b?.as_slice())
                .ok()
                .and_then(|p| inkluse_core::blob::BlobRef::from_proto(&p).ok())
                .ok_or(Error::Invalid("stored blob reference"))?;
            out.push((*r.id(), *r.ciphertext_hash(), r.sealed_len()));
        }
        Ok(out)
    }

    /// The blob reference of an attachment's file (`attachments.message`,
    /// `attachments.idx`), from the newest media entry holding it: what
    /// fetching and opening the file needs. `None` while the archive holds no
    /// copy, or when the seatbelts hold the message back. The reference
    /// carries the blob's key: hand it to no caller.
    pub fn attachment_blob(&self, message: i64, idx: i64) -> Result<Option<BlobRef>, Error> {
        let bytes: Option<Vec<u8>> = self
            .reader()?
            .query_row(
                "SELECT x.blob_ref FROM attachments v
                 JOIN t_attachments a ON a.message = v.message AND a.idx = v.idx
                 JOIN t_media x ON x.plaintext_hash = a.plaintext_hash
                 WHERE v.message = ?1 AND v.idx = ?2
                 ORDER BY x.observed_at_ms DESC, x.device DESC, x.generation DESC, x.epoch DESC, x.seq DESC LIMIT 1",
                (message, idx),
                |r| r.get(0),
            )
            .optional()?;
        bytes
            .map(|b| {
                BlobRef::decode(b.as_slice()).map_err(|_| Error::Invalid("stored blob reference"))
            })
            .transpose()
    }
}
