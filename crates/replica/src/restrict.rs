//! The seatbelts: one filter on every read of a full copy, the query verbs
//! and `sql` alike. They prevent accidents, not attacks: whoever holds the
//! read key can read the file without them.
//!
//! Every read runs on a connection from [`crate::Replica`]'s reader, on which
//! each documented view is shadowed by a temporary view of the same name that
//! leaves out the chats the seatbelts hold back, everything in them, and the
//! people only they name. A statement may name neither the schema `main` nor
//! anything that is not a documented view (`sql`), so it reads the shadowed
//! views or nothing.

use inkluse_model::stable;
use rusqlite::{Connection, params};

use crate::schema::{self, accepted};
use crate::{Error, Replica};

/// What every read leaves out unless told otherwise.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seatbelts {
    /// When set, only these chats appear. Each entry names a chat by any
    /// identifier of its person or group, in any letter case
    /// ([`Seatbelts::chat_name`]).
    pub agent_chats: Option<Vec<String>>,
    /// These chats never appear; named like `agent_chats`.
    pub hidden_chats: Vec<String>,
    /// Lifts `agent_chats` and `hidden_chats`.
    pub include_hidden: bool,
    /// Shows chats the account never accepted: a pending or declined message
    /// request, a blocked contact or group (`people.accepted`). Left out
    /// otherwise, so that a stranger cannot put text in front of a reader
    /// merely by writing to the account.
    pub include_unaccepted: bool,
}

impl Seatbelts {
    /// The stable identifier an entry of `agent_chats` or `hidden_chats`
    /// names, in its text form; `None` for an entry that names none.
    /// Spaces around it and letter case do not matter.
    pub fn chat_name(entry: &str) -> Option<String> {
        stable::parse(&entry.trim().to_lowercase()).map(|s| stable::text(&s))
    }
}

/// Every chat the copy knows of: chat state, messages, recipients.
macro_rules! chats {
    () => {
        "SELECT id FROM main.t_chat_state UNION SELECT chat FROM main.t_messages
         UNION SELECT id FROM main.t_recipients"
    };
}

/// The chats the entry `?1` stands for: a chat whose id it is, and every
/// recipient one of whose identifiers it is, letter case aside.
macro_rules! named {
    () => {
        concat!(
            "SELECT c.id FROM (",
            chats!(),
            ") c WHERE lower(c.id) = lower(?1)
             UNION SELECT recipient FROM main.i_identifiers WHERE lower(identifier) = lower(?1)"
        )
    };
}

/// An entry as [`named!`] takes it: its stable identifier when it names one.
fn entry(e: &str) -> String {
    Seatbelts::chat_name(e).unwrap_or_else(|| e.trim().to_owned())
}

/// Fills `temp.belt_out` with the chats `belts` hold back and shadows every
/// documented view on `conn`.
pub(crate) fn apply(conn: &Connection, belts: &Seatbelts) -> Result<(), Error> {
    conn.execute_batch(
        "CREATE TEMP TABLE belt_out (chat TEXT PRIMARY KEY) WITHOUT ROWID;
         CREATE TEMP TABLE belt_only (chat TEXT PRIMARY KEY) WITHOUT ROWID;",
    )?;
    if !belts.include_hidden {
        let mut out = conn.prepare(concat!("INSERT OR IGNORE INTO temp.belt_out ", named!()))?;
        for chat in &belts.hidden_chats {
            out.execute(params![entry(chat)])?;
        }
        if let Some(only) = &belts.agent_chats {
            let mut keep =
                conn.prepare(concat!("INSERT OR IGNORE INTO temp.belt_only ", named!()))?;
            for chat in only {
                keep.execute(params![entry(chat)])?;
            }
            conn.execute_batch(concat!(
                "INSERT OR IGNORE INTO temp.belt_out SELECT id FROM (",
                chats!(),
                ") WHERE id NOT IN (SELECT chat FROM temp.belt_only)"
            ))?;
        }
    }
    if !belts.include_unaccepted {
        conn.execute_batch(concat!(
            "INSERT OR IGNORE INTO temp.belt_out SELECT c.id FROM (",
            chats!(),
            ") c LEFT JOIN main.t_recipients r ON r.id = c.id WHERE NOT coalesce(",
            accepted!(),
            ", 0)"
        ))?;
    }
    // Later views read earlier ones: messages first, people last.
    let mut names: Vec<&str> = schema::view_names().collect();
    names.sort_by_key(|n| match *n {
        "messages" => 0,
        "people" => 2,
        _ => 1,
    });
    for name in names {
        let body = view(name).ok_or(Error::Invalid("a documented view has no seatbelted form"))?;
        conn.execute_batch(&format!("CREATE TEMP VIEW {name} AS {body};"))?;
    }
    Ok(())
}

/// The temporary view that stands in for the documented view `name`.
fn view(name: &str) -> Option<String> {
    let out = "(SELECT chat FROM temp.belt_out)";
    let by_message =
        |v: &str| format!("SELECT * FROM main.{v} WHERE message IN (SELECT id FROM temp.messages)");
    Some(match name {
        "messages" => format!("SELECT * FROM main.messages WHERE chat NOT IN {out}"),
        "chats" => format!("SELECT * FROM main.chats WHERE id NOT IN {out}"),
        "members" => format!("SELECT * FROM main.members WHERE chat NOT IN {out}"),
        "revisions" | "reactions" | "attachments" | "receipts" => by_message(name),
        // Recipients held back themselves, unless what may be seen names them.
        "people" => format!(
            "SELECT * FROM main.people p WHERE p.id NOT IN {out}
                OR p.id IN (SELECT person FROM temp.members)
                OR p.id IN (SELECT author FROM temp.messages)
                OR p.id IN (SELECT quote_author FROM temp.messages)
                OR p.id IN (SELECT author FROM temp.reactions)
                OR p.id IN (SELECT recipient FROM temp.receipts)"
        ),
        // The per-chat figures, without the chats held back.
        "import_reports" => format!(
            "SELECT snapshot, started_ms, finished_ms, complete_up_to_ms, complete_up_to,
                observations_written, observations_known, media_written, media_referenced,
                media_missing, dry_run,
                (SELECT json_group_array(json(c.value)) FROM json_each(r.chats) c
                 WHERE json_extract(c.value, '$.chat') IS NULL
                    OR json_extract(c.value, '$.chat') NOT IN {out}) AS chats,
                skipped, sealed
             FROM main.import_reports r"
        ),
        _ => return None,
    })
}

impl Replica {
    /// The entries of `agent_chats` and `hidden_chats`, with the list's
    /// name, that stand for no chat this copy knows; none while
    /// `include_hidden` lifts both lists.
    pub fn unmatched_chats(&self) -> Result<Vec<(&'static str, String)>, Error> {
        self.full()?;
        let b = &self.seatbelts;
        if b.include_hidden {
            return Ok(Vec::new());
        }
        let lists = [("hidden_chats", &b.hidden_chats[..])]
            .into_iter()
            .chain(b.agent_chats.as_deref().map(|a| ("agent_chats", a)));
        let mut st = self
            .conn
            .prepare(concat!("SELECT EXISTS (", named!(), ")"))?;
        let mut out = Vec::new();
        for (list, entries) in lists {
            for e in entries {
                if !st.query_row(params![entry(e)], |r| r.get::<_, bool>(0))? {
                    out.push((list, e.clone()));
                }
            }
        }
        Ok(out)
    }
}
