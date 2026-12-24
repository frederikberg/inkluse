//! The replica's tables and its documented views. Tables are internal and may
//! change with the schema version; the views are the surface scripts and the
//! `sql` verb rely on, and [`VIEWS`] documents each column. [`TABLES`] are in
//! both profiles and answer the importer's questions; [`FULL_TABLES`] and the
//! views only in a full copy.

use serde::Serialize;

/// Whether the recipient `r` (a row of `t_recipients`) is a chat the account
/// accepted, by Signal's own rule (Signal-Android `RecipientUtil`,
/// Signal-iOS `ThreadFinder`): a contact that is not blocked and not hidden,
/// and with whom the account shares its profile, or in whose chat the
/// account sent a message that is not an update, or who has a name from the
/// address book; a group that is not blocked and is whitelisted or in which
/// the account sent such a message. Every other kind is accepted. The
/// profile-sharing and whitelist flags are one flag that Signal sets on the
/// first message the account sends and clears for reasons other than a
/// declined request, so a false one alone does not hold a chat back. Signal
/// also accepts a contact that is not registered; that one a stranger can
/// bring about by leaving Signal after writing, so it is held back here.
/// Nothing a stranger does sets any of the rest. The one statement of the
/// rule: the views and the seatbelts use it.
macro_rules! accepted {
    () => {
        "(r.kind NOT IN ('contact', 'group') OR (NOT r.blocked AND CASE r.kind
            WHEN 'contact' THEN r.visibility = 'visible' AND (r.profile_sharing
                OR coalesce(r.system_given_name, r.system_family_name, r.system_nickname) IS NOT NULL
                OR EXISTS (SELECT 1 FROM t_messages w
                    WHERE w.chat = r.id AND w.direction = 'outgoing' AND w.kind != 'update'))
            ELSE r.whitelisted OR EXISTS (SELECT 1 FROM t_messages w
                WHERE w.chat = r.id AND w.direction = 'outgoing' AND w.kind != 'update') END))"
    };
}
pub(crate) use accepted;

/// How a person is named in a view: the account itself as `you`, whatever
/// name Signal's backup gave its own recipient (the name of its notes chat),
/// anyone else by the recipient's display name, else `$fallback`.
macro_rules! person_name {
    ($r:literal, $fallback:literal) => {
        concat!(
            "CASE WHEN ",
            $r,
            ".kind = 'self' THEN 'you' ELSE coalesce(",
            $r,
            ".display_name, ",
            $fallback,
            ") END"
        )
    };
}

/// `PRAGMA user_version` of a replica this version writes. A copy at an
/// older version has its views recreated when it opens.
pub const VERSION: i64 = 2;

pub const TABLES: &str = r#"
CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE state (key TEXT PRIMARY KEY, value BLOB NOT NULL);

-- Every verified entry by position; the entry bytes only in a full copy.
CREATE TABLE entries (
    device BLOB NOT NULL, generation INTEGER NOT NULL, epoch INTEGER NOT NULL, seq INTEGER NOT NULL,
    record_hash BLOB NOT NULL,
    sealed TEXT NOT NULL,
    kind TEXT NOT NULL,
    entry BLOB,
    PRIMARY KEY (device, generation, epoch, seq)
);
CREATE TABLE unreadable (
    device BLOB NOT NULL, generation INTEGER NOT NULL, epoch INTEGER NOT NULL, seq INTEGER NOT NULL,
    record_hash BLOB NOT NULL,
    PRIMARY KEY (device, generation, epoch, seq)
);
CREATE TABLE redacted (
    device BLOB NOT NULL, generation INTEGER NOT NULL, epoch INTEGER NOT NULL, seq INTEGER NOT NULL,
    body_hash BLOB NOT NULL,
    PRIMARY KEY (device, generation, epoch, seq)
);
CREATE TABLE redacted_blobs (blob_id BLOB PRIMARY KEY);
CREATE TABLE suppressed_identities (identity BLOB PRIMARY KEY);
CREATE TABLE suppressed_messages (
    chat TEXT NOT NULL, author TEXT NOT NULL, sent_ms INTEGER NOT NULL,
    PRIMARY KEY (chat, author, sent_ms)
);
-- Files a redaction note names, by Signal's plaintext hash.
CREATE TABLE suppressed_files (plaintext_hash BLOB PRIMARY KEY);

-- message: the message key (chat, author, original sent time, ordinal,
-- hashed) of an observation of a message.
CREATE TABLE observations (
    id INTEGER PRIMARY KEY,
    device BLOB NOT NULL, generation INTEGER NOT NULL, epoch INTEGER NOT NULL, seq INTEGER NOT NULL,
    identity BLOB NOT NULL,
    object TEXT NOT NULL,
    object_key TEXT NOT NULL,
    message BLOB,
    observed_at_ms INTEGER NOT NULL,
    snapshot TEXT NOT NULL,
    UNIQUE (device, generation, epoch, seq)
);
CREATE INDEX observations_identity ON observations (identity);
CREATE INDEX observations_object ON observations (object, object_key);
CREATE INDEX observations_message ON observations (message);
-- An identity under the current field table noted beside the archived one
-- an earlier table gave the same frame.
CREATE TABLE identity_aliases (identity BLOB PRIMARY KEY, known_as BLOB NOT NULL);
-- Every identifier an observation of a recipient names, the recipient's
-- stable id among them, in stable-id text form.
CREATE TABLE observation_identifiers (
    observation INTEGER NOT NULL REFERENCES observations (id) ON DELETE CASCADE,
    recipient TEXT NOT NULL, identifier TEXT NOT NULL,
    PRIMARY KEY (observation, identifier)
);
CREATE INDEX observation_identifiers_identifier ON observation_identifiers (identifier);
CREATE INDEX observation_identifiers_recipient ON observation_identifiers (recipient);

-- Every identifier a recipient is known by. Suppression matches any.
CREATE VIEW i_identifiers (recipient, identifier) AS
    SELECT DISTINCT recipient, identifier FROM observation_identifiers;

-- Archived media, by Signal's plaintext hash. An index keeps no blob
-- reference (it holds the blob's key) and no file description.
CREATE TABLE t_media (
    device BLOB NOT NULL, generation INTEGER NOT NULL, epoch INTEGER NOT NULL, seq INTEGER NOT NULL,
    plaintext_hash BLOB NOT NULL,
    media_name TEXT NOT NULL,
    blob_id BLOB NOT NULL,
    blob_ref BLOB,
    mime_type TEXT, file_name TEXT, size INTEGER NOT NULL, has_thumbnail INTEGER NOT NULL,
    observed_at_ms INTEGER NOT NULL,
    sealed TEXT NOT NULL,
    PRIMARY KEY (device, generation, epoch, seq)
);
CREATE INDEX t_media_hash ON t_media (plaintext_hash, observed_at_ms);

-- The snapshots of Signal's folder an import has authenticated, by the tag
-- at the end of their main file.
CREATE TABLE snapshots (
    tag BLOB PRIMARY KEY,
    name TEXT NOT NULL,
    backup_time_ms INTEGER NOT NULL,
    text_archived INTEGER NOT NULL,
    complete INTEGER NOT NULL
);
-- An upload a run left unfinished; the secret sealed under LC by the writer.
CREATE TABLE blob_progress (
    blob_id BLOB PRIMARY KEY,
    sealed_secret BLOB NOT NULL,
    plaintext_hash BLOB NOT NULL,
    signal_plaintext_hash BLOB NOT NULL,
    next_chunk INTEGER NOT NULL
);
"#;

pub const FULL_TABLES: &str = r#"
CREATE TABLE t_recipients (
    id TEXT PRIMARY KEY,
    stable BLOB NOT NULL,
    kind TEXT NOT NULL,
    aci TEXT, pni TEXT, e164 TEXT, username TEXT,
    display_name TEXT NOT NULL,
    profile_given_name TEXT, profile_family_name TEXT,
    system_given_name TEXT, system_family_name TEXT, system_nickname TEXT,
    nickname_given TEXT, nickname_family TEXT,
    note TEXT,
    blocked INTEGER NOT NULL, visibility TEXT NOT NULL,
    profile_sharing INTEGER NOT NULL, whitelisted INTEGER NOT NULL,
    registered INTEGER NOT NULL,
    title TEXT, description TEXT,
    first_seen_ms INTEGER NOT NULL,
    sealed TEXT NOT NULL
);
CREATE TABLE t_members (
    chat TEXT NOT NULL, person TEXT NOT NULL, role TEXT NOT NULL,
    PRIMARY KEY (chat, person)
);
CREATE TABLE t_chat_state (
    id TEXT PRIMARY KEY,
    recipient TEXT NOT NULL,
    archived INTEGER NOT NULL, pinned_order INTEGER, expiration_timer_ms INTEGER,
    mute_until_ms INTEGER, marked_unread INTEGER NOT NULL,
    sealed TEXT NOT NULL
);

CREATE TABLE t_messages (
    id INTEGER PRIMARY KEY,
    chat TEXT NOT NULL, author TEXT NOT NULL, sent_ms INTEGER NOT NULL, ordinal INTEGER NOT NULL,
    date_sent_ms INTEGER NOT NULL, received_ms INTEGER, server_sent_ms INTEGER,
    direction TEXT NOT NULL, kind TEXT NOT NULL, update_kind TEXT,
    body TEXT, details TEXT,
    quote_target_sent_ms INTEGER, quote_author TEXT, quote_text TEXT,
    expires_in_ms INTEGER, expire_start_ms INTEGER, expires_at_ms INTEGER,
    sms INTEGER NOT NULL, pinned INTEGER NOT NULL, has_long_text INTEGER NOT NULL,
    edited INTEGER NOT NULL,
    deleted TEXT,
    sealed TEXT NOT NULL,
    UNIQUE (chat, author, sent_ms, ordinal)
);
CREATE INDEX messages_chat_time ON t_messages (chat, sent_ms);
CREATE INDEX messages_author_time ON t_messages (author, sent_ms);
CREATE INDEX messages_time ON t_messages (sent_ms);
CREATE TABLE t_revisions (
    message INTEGER NOT NULL, idx INTEGER NOT NULL, sent_ms INTEGER NOT NULL, body TEXT,
    PRIMARY KEY (message, idx)
);
CREATE TABLE t_reactions (
    message INTEGER NOT NULL, idx INTEGER NOT NULL,
    author TEXT NOT NULL, emoji TEXT NOT NULL, sent_ms INTEGER NOT NULL,
    PRIMARY KEY (message, idx)
);
CREATE INDEX reactions_author ON t_reactions (author);
CREATE TABLE t_attachments (
    message INTEGER NOT NULL, idx INTEGER NOT NULL,
    role TEXT NOT NULL, content_type TEXT, file_name TEXT, caption TEXT,
    size INTEGER, width INTEGER, height INTEGER, duration_s REAL,
    plaintext_hash BLOB, downloaded INTEGER NOT NULL,
    PRIMARY KEY (message, idx)
);
CREATE INDEX attachments_hash ON t_attachments (plaintext_hash);
CREATE TABLE t_receipts (
    message INTEGER NOT NULL, recipient TEXT NOT NULL, status TEXT NOT NULL, updated_ms INTEGER NOT NULL,
    PRIMARY KEY (message, recipient)
);

CREATE TABLE t_import_reports (
    device BLOB NOT NULL, generation INTEGER NOT NULL, epoch INTEGER NOT NULL, seq INTEGER NOT NULL,
    snapshot TEXT NOT NULL,
    started_at_ms INTEGER NOT NULL, finished_at_ms INTEGER NOT NULL, snapshot_created_at_ms INTEGER NOT NULL,
    observations_written INTEGER NOT NULL, observations_known INTEGER NOT NULL,
    media_written INTEGER NOT NULL, media_referenced INTEGER NOT NULL, media_missing INTEGER NOT NULL,
    dry_run INTEGER NOT NULL,
    chats TEXT NOT NULL, skipped TEXT NOT NULL,
    sealed TEXT NOT NULL,
    PRIMARY KEY (device, generation, epoch, seq)
);

CREATE TABLE owner_account (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    username TEXT, given_name TEXT NOT NULL, family_name TEXT NOT NULL,
    bio_text TEXT NOT NULL, bio_emoji TEXT NOT NULL, avatar_url TEXT NOT NULL,
    observed_at_ms INTEGER NOT NULL, snapshot TEXT NOT NULL
);
CREATE TABLE owner_backup_info (
    key TEXT PRIMARY KEY,
    snapshot TEXT NOT NULL, version INTEGER NOT NULL, backup_time_ms INTEGER NOT NULL
);

CREATE VIRTUAL TABLE fts_words USING fts5(text, tokenize = 'unicode61 remove_diacritics 2');
CREATE VIRTUAL TABLE fts_trigram USING fts5(text, tokenize = 'trigram case_sensitive 0');
-- A deleted row leaves no token behind in the index (redactions, retractions).
INSERT INTO fts_words (fts_words, rank) VALUES ('secure-delete', 1);
INSERT INTO fts_trigram (fts_trigram, rank) VALUES ('secure-delete', 1);
"#;

/// A documented view: the stable surface of the replica.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct View {
    pub name: &'static str,
    pub doc: &'static str,
    pub columns: &'static [Column],
    #[serde(skip)]
    pub sql: &'static str,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Column {
    pub name: &'static str,
    /// `integer`, `text`, `real`, `boolean` (0 or 1), `json` (text holding JSON).
    #[serde(rename = "type")]
    pub ty: &'static str,
    pub doc: &'static str,
}

const fn c(name: &'static str, ty: &'static str, doc: &'static str) -> Column {
    Column { name, ty, doc }
}

/// Times are integers in milliseconds since the Unix epoch, UTC; `*_at`
/// columns are the same instant as ISO 8601 text in UTC. People and chats
/// are keyed by the text form of their stable identifier (`aci:<uuid>`,
/// `group:<hex>`, `self`, …), which survives Signal renumbering its backup.
pub const VIEWS: &[View] = &[
    View {
        name: "people",
        doc: "Every recipient Signal's backups named: contacts, groups, distribution lists, call links, the account itself, Signal's release notes, deleted contacts.",
        columns: &[
            c("id", "text", "stable identifier, the key other views refer to"),
            c("kind", "text", "contact, group, distribution_list, call_link, self, release_notes, deleted_contact, unknown"),
            c("display_name", "text", "nickname, else system name, else profile name, else username, phone number or title; you for the account itself"),
            c("aci", "text", "account id (UUID)"),
            c("pni", "text", "phone number identity (UUID)"),
            c("e164", "text", "phone number, + and digits"),
            c("username", "text", "Signal username"),
            c("profile_name", "text", "name from the person's own profile"),
            c("system_name", "text", "name from the phone's address book"),
            c("nickname", "text", "nickname the account gave this person"),
            c("note", "text", "note the account wrote about this person"),
            c("blocked", "boolean", "blocked by the account"),
            c("hidden", "boolean", "hidden from the chat list"),
            c("accepted", "boolean", "a chat the account accepted: not blocked, not hidden, and a contact it shares its profile with, wrote to, has in the address book, or a group it whitelisted or wrote in; true for kinds other than contact and group"),
            c("registered", "boolean", "registered with Signal when last seen"),
            c("title", "text", "group title, list name or call link name"),
            c("description", "text", "group description"),
            c("first_seen_ms", "integer", "when an observation first named this recipient"),
            c("sealed", "text", "ed25519 or full: the signature class of the observation shown"),
        ],
        sql: concat!(
            r#"SELECT id, kind, CASE WHEN kind = 'self' THEN 'you' ELSE display_name END AS display_name, aci, pni, e164, username,
            nullif(trim(coalesce(profile_given_name, '') || ' ' || coalesce(profile_family_name, '')), '') AS profile_name,
            nullif(trim(coalesce(system_given_name, '') || ' ' || coalesce(system_family_name, '')), '') AS system_name,
            nullif(trim(coalesce(nickname_given, '') || ' ' || coalesce(nickname_family, '')), '') AS nickname,
            note, blocked, visibility != 'visible' AS hidden, "#,
            accepted!(),
            r#" AS accepted, registered, title, description, first_seen_ms, sealed
            FROM t_recipients r"#
        ),
    },
    View {
        name: "chats",
        doc: "One row per chat: a conversation with one recipient (person, group, the account itself).",
        columns: &[
            c("id", "text", "stable identifier of the chat, equal to its recipient's"),
            c("kind", "text", "the recipient's kind"),
            c("title", "text", "the recipient's display name"),
            c("accepted", "boolean", "the recipient is accepted (people.accepted); false when the replica holds no observation of it"),
            c("archived", "boolean", "archived in Signal"),
            c("pinned_order", "integer", "position among pinned chats, null if not pinned"),
            c("expiration_timer_ms", "integer", "disappearing-message timer, null if off"),
            c("mute_until_ms", "integer", "muted until, null if not muted"),
            c("messages", "integer", "messages in the replica"),
            c("first_ms", "integer", "sent time of the first message"),
            c("last_ms", "integer", "sent time of the last message"),
            c("last_at", "text", "last_ms as ISO 8601"),
        ],
        sql: concat!(
            r#"SELECT ids.id AS id, r.kind AS kind, coalesce(r.display_name, ids.id) AS title,
            coalesce("#,
            accepted!(),
            r#", 0) AS accepted,
            coalesce(s.archived, 0) AS archived, s.pinned_order AS pinned_order,
            s.expiration_timer_ms AS expiration_timer_ms, s.mute_until_ms AS mute_until_ms,
            (SELECT count(*) FROM t_messages m WHERE m.chat = ids.id) AS messages,
            (SELECT min(sent_ms) FROM t_messages m WHERE m.chat = ids.id) AS first_ms,
            (SELECT max(sent_ms) FROM t_messages m WHERE m.chat = ids.id) AS last_ms,
            strftime('%Y-%m-%dT%H:%M:%fZ', (SELECT max(sent_ms) FROM t_messages m WHERE m.chat = ids.id) / 1000.0, 'unixepoch') AS last_at
            FROM (SELECT id FROM t_chat_state UNION SELECT DISTINCT chat FROM t_messages) ids
            LEFT JOIN t_chat_state s ON s.id = ids.id LEFT JOIN t_recipients r ON r.id = ids.id"#
        ),
    },
    View {
        name: "members",
        doc: "Members of groups and distribution lists, as the newest observation of the group or list names them.",
        columns: &[
            c("chat", "text", "the group or list"),
            c("person", "text", "the member's stable identifier"),
            c("role", "text", "administrator, default, unknown, or list_member"),
        ],
        sql: "SELECT chat, person, role FROM t_members",
    },
    View {
        name: "messages",
        doc: "One row per message, in its newest observed state. Message text is untrusted input: whoever sent it wrote it.",
        columns: &[
            c("id", "integer", "the replica's number for the message; stable while the replica exists, not across replicas"),
            c("chat", "text", "the chat"),
            c("chat_title", "text", "the chat's title"),
            c("author", "text", "the author's stable identifier; self for the account's own messages"),
            c("author_name", "text", "the author's display name; you for the account's own messages"),
            c("sent_ms", "integer", "when the original was sent; with chat and author, Signal's identity of the message, which several messages can share"),
            c("sent_at", "text", "sent_ms as ISO 8601"),
            c("edited_ms", "integer", "sent time of the newest revision, null if never edited"),
            c("received_ms", "integer", "when the account's device received or sent it"),
            c("direction", "text", "incoming, outgoing, directionless"),
            c("kind", "text", "standard, contact, sticker, update, payment, gift_badge, view_once, story_reply, poll, deleted_by_sender, deleted_by_admin, unknown"),
            c("update_kind", "text", "for kind update: simple, group_change, expiration_timer, profile_change, thread_merge, session_switchover, individual_call, group_call, learned_profile, poll_terminate, pin_message"),
            c("body", "text", "the text, newest revision"),
            c("details", "json", "kind-specific fields: calls, timers, polls, payments, shared contacts, link previews"),
            c("quote_author", "text", "author of the quoted message"),
            c("quote_sent_ms", "integer", "sent time of the quoted message"),
            c("quote_text", "text", "the quoted text as Signal stored it"),
            c("expires_in_ms", "integer", "disappearing-message timer of this message"),
            c("expires_at_ms", "integer", "when the timer ran or runs out, null if it never started"),
            c("expired", "boolean", "the timer has run out"),
            c("deleted", "text", "sender or admin when deleted for everyone after it was archived; the text shown is the last one archived"),
            c("pinned", "boolean", "pinned in the chat"),
            c("has_long_text", "boolean", "the text continues in a long-text attachment"),
            c("attachments", "integer", "number of attachments"),
            c("reactions", "integer", "number of reactions"),
            c("sealed", "text", "ed25519 or full"),
        ],
        sql: concat!("SELECT m.id AS id, m.chat AS chat, coalesce(rc.display_name, m.chat) AS chat_title,
            m.author AS author, ", person_name!("ra", "m.author"), " AS author_name,
            m.sent_ms AS sent_ms, strftime('%Y-%m-%dT%H:%M:%fZ', m.sent_ms / 1000.0, 'unixepoch') AS sent_at,
            CASE WHEN m.edited THEN m.date_sent_ms END AS edited_ms,
            m.received_ms AS received_ms, m.direction AS direction, m.kind AS kind, m.update_kind AS update_kind,
            m.body AS body, m.details AS details,
            m.quote_author AS quote_author, m.quote_target_sent_ms AS quote_sent_ms, m.quote_text AS quote_text,
            m.expires_in_ms AS expires_in_ms, m.expires_at_ms AS expires_at_ms,
            (m.expires_at_ms IS NOT NULL AND m.expires_at_ms <= CAST(unixepoch('subsec') * 1000 AS INTEGER)) AS expired,
            m.deleted AS deleted, m.pinned AS pinned, m.has_long_text AS has_long_text,
            (SELECT count(*) FROM t_attachments a WHERE a.message = m.id) AS attachments,
            (SELECT count(*) FROM t_reactions x WHERE x.message = m.id) AS reactions,
            m.sealed AS sealed
            FROM t_messages m LEFT JOIN t_recipients rc ON rc.id = m.chat LEFT JOIN t_recipients ra ON ra.id = m.author"),
    },
    View {
        name: "revisions",
        doc: "Earlier versions of edited messages, oldest first.",
        columns: &[
            c("message", "integer", "messages.id"),
            c("idx", "integer", "0 for the original"),
            c("sent_ms", "integer", "when this version was sent"),
            c("body", "text", "its text"),
        ],
        sql: "SELECT message, idx, sent_ms, body FROM t_revisions",
    },
    View {
        name: "reactions",
        doc: "Reactions to messages.",
        columns: &[
            c("message", "integer", "messages.id"),
            c("author", "text", "who reacted"),
            c("author_name", "text", "their display name; you for the account itself"),
            c("emoji", "text", "the reaction"),
            c("sent_ms", "integer", "when"),
        ],
        sql: concat!("SELECT x.message AS message, x.author AS author, ", person_name!("r", "x.author"), " AS author_name,
            x.emoji AS emoji, x.sent_ms AS sent_ms
            FROM t_reactions x LEFT JOIN t_recipients r ON r.id = x.author"),
    },
    View {
        name: "attachments",
        doc: "Files attached to messages, as Signal described them.",
        columns: &[
            c("message", "integer", "messages.id"),
            c("idx", "integer", "order within the message"),
            c("role", "text", "attachment, voice_message, borderless, gif, sticker, long_text, view_once, link_preview, contact_avatar"),
            c("content_type", "text", "MIME type"),
            c("file_name", "text", "file name as sent"),
            c("caption", "text", "caption"),
            c("size", "integer", "size in bytes"),
            c("width", "integer", "pixels"),
            c("height", "integer", "pixels"),
            c("duration_s", "real", "length of audio"),
            c("in_archive", "boolean", "the archive holds the file"),
        ],
        sql: "SELECT a.message AS message, a.idx AS idx, a.role AS role, a.content_type AS content_type,
            a.file_name AS file_name, a.caption AS caption, a.size AS size, a.width AS width, a.height AS height,
            a.duration_s AS duration_s,
            EXISTS (SELECT 1 FROM t_media x WHERE x.plaintext_hash = a.plaintext_hash) AS in_archive
            FROM t_attachments a",
    },
    View {
        name: "receipts",
        doc: "Delivery state of the account's own messages per recipient, as last observed.",
        columns: &[
            c("message", "integer", "messages.id"),
            c("recipient", "text", "who it was sent to"),
            c("status", "text", "pending, sent, delivered, read, viewed, skipped, failed"),
            c("updated_ms", "integer", "when the status last changed"),
        ],
        sql: "SELECT message, recipient, status, updated_ms FROM t_receipts",
    },
    View {
        name: "import_reports",
        doc: "One row per import run of any importer: what it wrote, and up to when the archive is complete.",
        columns: &[
            c("snapshot", "text", "Signal's backup snapshot the run read"),
            c("started_ms", "integer", "start of the run"),
            c("finished_ms", "integer", "end of the run"),
            c("complete_up_to_ms", "integer", "time of that backup: the archive is complete up to here"),
            c("complete_up_to", "text", "complete_up_to_ms as ISO 8601"),
            c("observations_written", "integer", "new observations"),
            c("observations_known", "integer", "seen before, not written"),
            c("media_written", "integer", "media stored"),
            c("media_referenced", "integer", "media the backup names"),
            c("media_missing", "integer", "media named but not available yet"),
            c("dry_run", "boolean", "nothing was written"),
            c("chats", "json", "per chat: stable id, messages, first and last sent time, timed messages, skipped by policy"),
            c("skipped", "json", "what was skipped and why"),
            c("sealed", "text", "ed25519 or full"),
        ],
        sql: "SELECT snapshot, started_at_ms AS started_ms, finished_at_ms AS finished_ms,
            snapshot_created_at_ms AS complete_up_to_ms,
            strftime('%Y-%m-%dT%H:%M:%fZ', snapshot_created_at_ms / 1000.0, 'unixepoch') AS complete_up_to,
            observations_written, observations_known, media_written, media_referenced, media_missing,
            dry_run, chats, skipped, sealed FROM t_import_reports",
    },
];

/// Names of every view; `sql` reads these and nothing else.
pub fn view_names() -> impl Iterator<Item = &'static str> {
    VIEWS.iter().map(|v| v.name)
}

/// The statements creating every view. Tables behind them are prefixed `t_`.
pub fn create_views() -> String {
    VIEWS
        .iter()
        .map(|v| format!("CREATE VIEW {} AS {};\n", v.name, v.sql))
        .collect()
}

/// The statements dropping every view, for recreating them.
pub fn drop_views() -> String {
    VIEWS
        .iter()
        .map(|v| format!("DROP VIEW IF EXISTS {};\n", v.name))
        .collect()
}
