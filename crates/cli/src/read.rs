//! The commands on the read key: sync, which also configures this computer
//! the first time, and every read of the local copy. Each read goes through
//! the seatbelts and carries the archive's state ([`archive`]).

use std::io::{IsTerminal, Read, Write};
use std::path::Path;

use inkluse_client::blobs::{read_blob, verify_blobs};
use inkluse_client::clocks::{Health, Level, SealClass};
use inkluse_client::read_key::ReadKey;
use inkluse_client::reader::{Finding, NullConsumer, Reader, ReaderConfig};
use inkluse_core::text::{TextKind, encode, hex_encode};
use inkluse_replica::sync::Options;
use inkluse_replica::{Around, Filter as ReplicaFilter, GroupBy, Replica, SqlLimits, StatsQuery};
use serde_json::{Value, json};

use crate::config::Config;
use crate::fail::{Code, Fail, Result};
use crate::output::{self, emit, message, pairs, table, untrusted};
use crate::vault;
use crate::{By, Filter, When};

/// The local copy's state key for what the last sync found.
const LAST_SYNC: &str = "cli/last-sync";

impl When {
    fn apply(&self, f: &mut ReplicaFilter) -> Result<()> {
        f.since_ms = self.since.as_deref().map(crate::time::parse).transpose()?;
        f.until_ms = self.until.as_deref().map(crate::time::parse).transpose()?;
        f.include_expired = self.include_expired;
        f.include_deleted = self.include_deleted;
        Ok(())
    }
}

impl Filter {
    fn to_replica(&self) -> Result<ReplicaFilter> {
        let mut f = ReplicaFilter {
            chats: self.chats.clone(),
            exclude_chats: self.not_chats.clone(),
            authors: self.authors.clone(),
            ..ReplicaFilter::default()
        };
        self.when.apply(&mut f)?;
        Ok(f)
    }
}

/// The local copy, opened with the read key's keys, with the seatbelts on.
/// Before the first sync there is none. An entry of `hidden_chats` or
/// `agent_chats` that stands for no chat of the copy is a line on standard
/// error at every read: it holds nothing back, and is likely a mistake.
fn open_copy(cfg: &Config) -> Result<(Replica, ReadKey)> {
    if !cfg.local_copy.exists() {
        return Err(Fail::not_configured());
    }
    let rk = vault::read_key(cfg)?;
    let replica = open_full(cfg, &rk)?;
    for (list, entry) in replica.unmatched_chats()? {
        eprintln!("inkluse: {list} names {entry}, which is no chat of the local copy");
    }
    Ok((replica, rk))
}

/// The local copy under the read key's keys, with the seatbelts on.
fn open_full(cfg: &Config, rk: &ReadKey) -> Result<Replica> {
    let mut replica = open_local(cfg, rk)?;
    replica.set_seatbelts(cfg.seatbelts.clone());
    Ok(replica)
}

/// The local copy under the read key's keys, created with its directory if
/// there is none. The copy is keyed with the newest generation it has read,
/// so a read key of this archive that does not open it is one from before a
/// rotation.
pub fn open_local(cfg: &Config, rk: &ReadKey) -> Result<Replica> {
    if let Some(dir) = cfg
        .local_copy
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| Fail::io(dir.display(), e))?;
    }
    match Replica::open_full(&cfg.local_copy, &rk.keys) {
        Err(inkluse_replica::Error::WrongKey)
            if cfg.anchor.is_some() && vault::anchor(cfg)? == rk.owner_anchor =>
        {
            Err(Fail::old_read_key())
        }
        r => Ok(r?),
    }
}

pub use inkluse_client::iso;

/// How far the local copy is complete and how far to trust it, as of now:
/// part of every document read from it. The verdicts are the client's judge
/// over the clocks the last sync verified, so a copy not synced for days
/// shows its devices' clocks that old.
fn archive(cfg: &Config, replica: &Replica, rk: &ReadKey) -> Result<Value> {
    let reader = inkluse_replica::sync::reader(replica, rk, cfg.page_size)?;
    let devices = reader.device_reports(&cfg.thresholds, inkluse_client::now_ms());
    let last: Option<Value> = replica
        .state(LAST_SYNC)?
        .and_then(|b| serde_json::from_slice(&b).ok());
    let mut reasons: Vec<&'static str> = Vec::new();
    let synced_at_ms = last.as_ref().and_then(|l| l["synced_at_ms"].as_i64());
    let verified = last.as_ref().is_some_and(|l| l["verified"] == json!(true));
    if synced_at_ms.is_none() {
        reasons.push("never_synced");
    } else if !verified {
        reasons.push("last_sync_did_not_verify");
    }
    let mut complete_up_to_ms: Option<i64> = None;
    let mut seal_class: Option<SealClass> = None;
    let mut judged = false;
    let mut shown = Vec::new();
    for d in &devices {
        let level = |l: Level, warning, alarm| match l {
            Level::Fresh => None,
            Level::Warning => Some(warning),
            Level::Alarm => Some(alarm),
        };
        match d.verdict.health {
            Health::NotJudged => {}
            Health::Unverified => {
                judged = true;
                reasons.push("device_unverified");
            }
            Health::Judged {
                device,
                source,
                seal,
                failed,
                behind_rotation,
            } => {
                judged = true;
                reasons.extend(level(device, "phone_clock_warning", "phone_clock_alarm"));
                reasons.extend(level(source, "source_clock_warning", "source_clock_alarm"));
                reasons.extend(level(seal, "seal_clock_warning", "seal_clock_alarm"));
                if failed {
                    reasons.push("last_run_failed");
                }
                if behind_rotation {
                    reasons.push("behind_rotation");
                }
            }
        }
        if !d.revoked && d.clock.checkpoint_wall_ms.is_some() {
            if d.clock.source_as_of_ms > 0 {
                complete_up_to_ms = complete_up_to_ms.max(Some(d.clock.source_as_of_ms));
            }
            seal_class = Some(match (seal_class, d.verdict.class) {
                (Some(SealClass::Ed25519), _) | (_, SealClass::Ed25519) => SealClass::Ed25519,
                _ => SealClass::Full,
            });
        }
        shown.push(json!({
            "device": d.device,
            "revoked": d.revoked,
            "phone_clock_ms": d.clock.checkpoint_wall_ms,
            "source_clock_ms": (d.clock.source_as_of_ms > 0).then_some(d.clock.source_as_of_ms),
            "seal_clock_ms": d.clock.newest_seal_wall_ms,
            "generation": d.clock.checkpoint_generation,
            "health": d.verdict.health,
            "seal_class": d.verdict.class,
        }));
    }
    if synced_at_ms.is_some() && !judged {
        reasons.push("no_watched_device");
    }
    reasons.sort_unstable();
    reasons.dedup();
    Ok(json!({
        "complete_up_to_ms": complete_up_to_ms,
        "complete_up_to": complete_up_to_ms.map(iso),
        "synced_at_ms": synced_at_ms,
        "synced_at": synced_at_ms.map(iso),
        "verified": verified,
        "stale": !reasons.is_empty(),
        "reasons": reasons,
        "seal_class": seal_class,
        "devices": shown,
    }))
}

/// What a person does about a device that writes on behind a rotation, from
/// its document (`device`, `health`, `generation`).
pub fn behind_rotation_line(dev: &Value) -> Option<String> {
    (dev["health"]["behind_rotation"] == json!(true)
        || dev["verdict"]["health"]["behind_rotation"] == json!(true))
    .then(|| {
        let generation = dev["generation"]
            .as_u64()
            .or(dev["clock"]["checkpoint_generation"].as_u64())
            .map_or("an older".into(), |g| g.to_string());
        format!(
            "ROTATION NOT SEEN: device {} writes on under key generation {generation}, which the \
             device list retired: a read key from before that rotation still reads what it \
             writes. The vault has not shown it the new device list. Open Inkluse on that \
             phone: if it does not ask for the archive key (The archive got a new key) on its \
             next run, the vault withholds the device list from it, and the old read key reads \
             on.\n",
            dev["device"].as_str().unwrap_or("?")
        )
    })
}

/// The line a table starts with: the same state, for a person.
fn archive_line(a: &Value) -> String {
    let mut s = format!(
        "archive: complete up to {} · synced {}",
        a["complete_up_to"]
            .as_str()
            .unwrap_or("nothing imported yet"),
        a["synced_at"].as_str().unwrap_or("never")
    );
    if a["stale"] == json!(true) {
        s.push_str(" · STALE: ");
        s.push_str(
            &a["reasons"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    s + "\n"
}

/// The store the read key's archive lives in.
fn store_for(cfg: &Config, rk: &ReadKey) -> Result<Box<dyn inkluse_client::store::Store>> {
    vault::open(cfg, &vault::location(cfg)?, &rk.owner_anchor)
}

/// The device list a read of the vault starts from: the memory is the
/// floor, and the read key's pin only raises a lower one, which the memory
/// then holds.
pub fn floor(
    memory: &mut inkluse_client::status::Memory,
    rk: &ReadKey,
) -> Result<Option<inkluse_core::record::Pin>> {
    let floor = memory
        .reader_floor(rk.floor.as_ref())
        .map_err(|e| match e {
            inkluse_client::Error::Alarm(why) => Fail::new(Code::Unverified, why),
            other => other.into(),
        })?;
    if let Some(f) = &floor {
        memory.remember_directory(f);
    }
    Ok(floor)
}

pub fn sync(
    cfg: &Config,
    j: bool,
    from_start: bool,
    accept_revocation: Option<&str>,
) -> Result<Code> {
    let accept_revocation = accept_revocation
        .map(|d| {
            inkluse_core::text::hex_decode(d)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| Fail::usage(format!("`{d}` is not a device id (32 hex characters)")))
        })
        .transpose()?;
    let rk = vault::read_key(cfg)?;
    let oa = rk.owner_anchor;
    let anchor_text = encode(TextKind::OwnerAnchor, &oa)?;
    if cfg.anchor.is_some() && vault::anchor(cfg)? != oa {
        return Err(Fail::usage(
            "this computer is configured for another archive than the read key's: give it \
             that archive's read key, or another state_dir and local_copy",
        ));
    }
    let loc = vault::location_for(cfg, &rk)?;
    let mut memory = vault::memory(cfg, &oa)?;
    let mut rk = rk;
    rk.floor = floor(&mut memory, &rk)?;
    let configured = cfg.vault.is_none() || cfg.anchor.is_none();
    if configured {
        cfg.write_archive(
            cfg.vault.is_none().then_some(rk.vault.as_str()),
            &anchor_text,
        )?;
    }
    vault::save_memory(cfg, &memory)?;

    let mut replica = open_full(cfg, &rk)?;
    let store = vault::open(cfg, &loc, &oa)?;
    // Records a store withheld or broke are asked for again only from the start.
    let again = replica
        .state(LAST_SYNC)?
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .is_some_and(|l| l["read_again"] == json!(true));
    let from_start = from_start || again;
    let now = inkluse_client::now_ms();
    let options = Options {
        page_size: cfg.page_size,
        thresholds: cfg.thresholds,
        from_start,
        accept_revocation,
    };
    let synced = match inkluse_replica::sync::sync(&mut replica, store.as_ref(), &rk, &options, now)
    {
        Ok(s) => s,
        Err(inkluse_client::Error::Alarm(why)) => {
            let record = json!({"synced_at_ms": now, "verified": false, "read_again": false});
            replica.apply(&[], &[(LAST_SYNC, record.to_string().as_bytes())])?;
            return Err(Fail::new(
                Code::Unverified,
                format!("verification stopped: {why}"),
            ));
        }
        Err(e) => return Err(e.into()),
    };
    let report = &synced.report;
    let read_again = report
        .findings
        .iter()
        .any(|f| matches!(f, Finding::Waiting { .. } | Finding::Refused { .. }));
    let verified = report.findings.is_empty();
    let record = json!({"synced_at_ms": now, "verified": verified, "read_again": read_again});
    replica.apply(&[], &[(LAST_SYNC, record.to_string().as_bytes())])?;

    let reader = inkluse_replica::sync::reader(&replica, &rk, cfg.page_size)?;
    let current = reader.directory().map(|d| rk.check_current(d));
    if let Some(d) = reader.directory() {
        memory.remember_directory(&d.pin);
        vault::save_memory(cfg, &memory)?;
    }
    let doc = json!({
        "archive": archive(cfg, &replica, &rk)?,
        "configured": configured,
        "from_start": from_start,
        "directory_version": report.directory_version,
        "redactions": report.redactions,
        "records_seen": report.records_seen,
        "entries": report.entries,
        "applied": synced.applied,
        "no_key": synced.no_key,
        "findings": report.findings,
    });
    let doc_behind_rotation = doc["archive"]["reasons"]
        .as_array()
        .is_some_and(|r| r.contains(&json!("behind_rotation")));
    emit(j, "sync", doc, |d| {
        let mut s = archive_line(&d["archive"]);
        s.push_str(&pairs(
            d,
            &[
                "configured",
                "from_start",
                "directory_version",
                "records_seen",
                "entries",
            ],
        ));
        s.push_str(&format!(
            "new: {}  known: {}  withdrawn: {}  redacted: {}  unreadable: {}  without key: {}\n",
            d["applied"]["new"],
            d["applied"]["known"],
            d["applied"]["withdrawn"],
            d["applied"]["redacted"],
            d["applied"]["unreadable"],
            d["no_key"]
        ));
        for f in d["findings"].as_array().into_iter().flatten() {
            s.push_str(&format!("finding: {}\n", output::cell(f)));
        }
        for dev in d["archive"]["devices"].as_array().into_iter().flatten() {
            s.extend(behind_rotation_line(dev));
        }
        s
    });
    if let Some(Err(e)) = current {
        return Err(e.into());
    }
    Ok(if !verified {
        Code::Unverified
    } else if doc_behind_rotation {
        Code::BehindRotation
    } else {
        Code::Ok
    })
}

fn message_rows(messages: &[Value]) -> String {
    let rows: Vec<Value> = messages
        .iter()
        .map(|m| {
            json!({
                "id": m["id"], "sent_at": m["sent_at"], "chat": m["chat_title"],
                "author": m["author_name"],
                "text": if m["body"].is_null() { m["kind"].clone() } else { m["body"].clone() },
            })
        })
        .collect();
    table(&rows, &["id", "sent_at", "chat", "author", "text"])
}

pub fn search(
    cfg: &Config,
    j: bool,
    text: &str,
    filter: &Filter,
    limit: Option<u32>,
    offset: u32,
) -> Result<Code> {
    let (replica, rk) = open_copy(cfg)?;
    let hits = replica.search(
        text,
        &filter.to_replica()?,
        limit.unwrap_or(cfg.limits.search),
        offset,
    )?;
    let results: Vec<Value> = hits
        .iter()
        .map(|h| {
            json!({
                "message": message(&h.message),
                "snippet": h.snippet.as_deref().map_or(Value::Null, untrusted),
                "matched": h.matched,
            })
        })
        .collect();
    let doc = json!({"archive": archive(cfg, &replica, &rk)?, "results": results});
    emit(j, "search", doc, |d| {
        let msgs: Vec<Value> = d["results"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                let mut m = r["message"].clone();
                if !r["snippet"].is_null() {
                    m["body"] = r["snippet"].clone();
                }
                m
            })
            .collect();
        archive_line(&d["archive"]) + &message_rows(&msgs)
    });
    Ok(Code::Ok)
}

fn sql_limits(cfg: &Config) -> SqlLimits {
    SqlLimits {
        max_rows: cfg.limits.sql_rows,
        timeout: std::time::Duration::from_secs(cfg.limits.sql_seconds),
    }
}

pub fn sql(cfg: &Config, j: bool, query: &str) -> Result<Code> {
    let query = if query == "-" {
        let mut q = String::new();
        std::io::stdin()
            .read_to_string(&mut q)
            .map_err(|e| Fail::io("reading the statement", e))?;
        q
    } else {
        query.to_owned()
    };
    let (replica, rk) = open_copy(cfg)?;
    let r = replica.sql(&query, &sql_limits(cfg)).map_err(|e| match e {
        // SQLite refuses some statements while preparing them: the caller's to fix.
        inkluse_replica::Error::Sqlite(_) => Fail::usage(e.to_string()),
        other => other.into(),
    })?;
    let doc = json!({
        "archive": archive(cfg, &replica, &rk)?,
        "columns": r.columns,
        "rows": untrusted(r.rows),
        "truncated": r.truncated,
    });
    emit(j, "sql", doc, |d| {
        let cols: Vec<&str> = d["columns"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let rows: Vec<Value> = d["rows"]["untrusted"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|row| {
                Value::Object(
                    cols.iter()
                        .zip(row.as_array().into_iter().flatten())
                        .map(|(c, v)| (c.to_string(), v.clone()))
                        .collect(),
                )
            })
            .collect();
        let mut s = archive_line(&d["archive"]) + &table(&rows, &cols);
        if d["truncated"] == json!(true) {
            s.push_str("(truncated at limits.sql_rows)\n");
        }
        s
    });
    Ok(Code::Ok)
}

pub fn stats(
    cfg: &Config,
    j: bool,
    by: By,
    utc_offset: Option<&str>,
    filter: &Filter,
    limit: Option<u32>,
) -> Result<Code> {
    let (replica, rk) = open_copy(cfg)?;
    let group_by = match by {
        By::Total => GroupBy::Total,
        By::Chat => GroupBy::Chat,
        By::Author => GroupBy::Author,
        By::Kind => GroupBy::Kind,
        By::Year => GroupBy::Year,
        By::Month => GroupBy::Month,
        By::Day => GroupBy::Day,
        By::Weekday => GroupBy::Weekday,
        By::Hour => GroupBy::Hour,
    };
    let offset = utc_offset
        .map(crate::time::offset)
        .transpose()?
        .unwrap_or(0);
    let s = replica.stats(&StatsQuery {
        group_by,
        filter: filter.to_replica()?,
        utc_offset_minutes: offset,
        limit: limit.unwrap_or(0),
    })?;
    let rows: Vec<Value> = s
        .rows
        .iter()
        .map(|r| {
            json!({
                "key": r.key, "label": untrusted(r.label.as_str()), "messages": r.messages,
                "first_ms": r.first_ms, "last_ms": r.last_ms,
                "attachments": r.attachments, "reactions": r.reactions,
            })
        })
        .collect();
    let doc = json!({
        "archive": archive(cfg, &replica, &rk)?,
        "utc_offset_minutes": offset,
        "rows": rows,
    });
    emit(j, "stats", doc, |d| {
        archive_line(&d["archive"])
            + &table(
                d["rows"].as_array().map(Vec::as_slice).unwrap_or(&[]),
                &["label", "messages", "attachments", "reactions", "key"],
            )
    });
    Ok(Code::Ok)
}

pub struct Centre {
    pub around: Option<i64>,
    pub at: Option<String>,
    pub oldest: bool,
}

pub fn read(
    cfg: &Config,
    j: bool,
    chat: &str,
    centre: Centre,
    before: Option<u32>,
    after: Option<u32>,
    when: &When,
) -> Result<Code> {
    let (replica, rk) = open_copy(cfg)?;
    let around = match (centre.around, centre.at, centre.oldest) {
        (Some(id), _, _) => Around::Message(id),
        (_, Some(t), _) => Around::Time(crate::time::parse(&t)?),
        (_, _, true) => Around::Oldest,
        _ => Around::Newest,
    };
    let mut f = ReplicaFilter::default();
    when.apply(&mut f)?;
    let messages = replica.read(
        chat,
        around,
        before.unwrap_or(cfg.limits.read_before),
        after.unwrap_or(cfg.limits.read_after),
        &f,
    )?;
    let doc = json!({
        "archive": archive(cfg, &replica, &rk)?,
        "chat": chat,
        "messages": messages.iter().map(message).collect::<Vec<_>>(),
    });
    emit(j, "read", doc, |d| {
        archive_line(&d["archive"])
            + &message_rows(d["messages"].as_array().map(Vec::as_slice).unwrap_or(&[]))
    });
    Ok(Code::Ok)
}

pub fn chats(cfg: &Config, j: bool) -> Result<Code> {
    let (replica, rk) = open_copy(cfg)?;
    let rows: Vec<Value> = replica
        .chats(&ReplicaFilter::default())?
        .iter()
        .map(|c| {
            json!({
                "id": c.id, "kind": c.kind, "title": untrusted(c.title.as_str()),
                "archived": c.archived, "messages": c.messages,
                "first_ms": c.first_ms, "last_ms": c.last_ms,
            })
        })
        .collect();
    let doc = json!({"archive": archive(cfg, &replica, &rk)?, "chats": rows});
    emit(j, "chats", doc, |d| {
        archive_line(&d["archive"])
            + &table(
                d["chats"].as_array().map(Vec::as_slice).unwrap_or(&[]),
                &["title", "messages", "kind", "id"],
            )
    });
    Ok(Code::Ok)
}

pub fn people(cfg: &Config, j: bool, name: &str, limit: Option<u32>) -> Result<Code> {
    let (replica, rk) = open_copy(cfg)?;
    let u = |v: &Option<String>| v.as_deref().map_or(Value::Null, untrusted);
    let rows: Vec<Value> = replica
        .people(name, limit.unwrap_or(cfg.limits.people))?
        .iter()
        .map(|p| {
            json!({
                "id": p.id, "kind": p.kind,
                "display_name": untrusted(p.display_name.as_str()),
                "e164": p.e164, "username": u(&p.username),
                "profile_name": u(&p.profile_name), "system_name": u(&p.system_name),
                "nickname": u(&p.nickname),
            })
        })
        .collect();
    let doc = json!({"archive": archive(cfg, &replica, &rk)?, "people": rows});
    emit(j, "people", doc, |d| {
        archive_line(&d["archive"])
            + &table(
                d["people"].as_array().map(Vec::as_slice).unwrap_or(&[]),
                &["display_name", "e164", "username", "id"],
            )
    });
    Ok(Code::Ok)
}

/// The JSON Schema every `--json` document validates against, with the
/// notice every document carries.
pub fn documents_schema() -> Value {
    let mut s: Value =
        serde_json::from_str(include_str!("schema.json")).expect("the built-in schema parses");
    s["$defs"]["notice"] = json!({
        "const": output::NOTICE,
        "description": "the fixed text every document carries",
    });
    s
}

pub fn schema(j: bool) -> Result<Code> {
    let documents = documents_schema();
    let doc = json!({"views": Replica::schema(), "documents": documents});
    emit(j, "schema", doc, |_| {
        let mut s = String::new();
        for v in Replica::schema() {
            s.push_str(&format!("{}: {}\n", v.name, v.doc));
            for c in v.columns {
                s.push_str(&format!("  {} ({}): {}\n", c.name, c.ty, c.doc));
            }
        }
        s
    });
    Ok(Code::Ok)
}

pub fn media_get(
    cfg: &Config,
    j: bool,
    message_id: i64,
    index: i64,
    out: &str,
    max_bytes: Option<u64>,
) -> Result<Code> {
    let (replica, rk) = open_copy(cfg)?;
    let r = replica.attachment_blob(message_id, index)?.ok_or_else(|| {
        Fail::error(format!(
            "the archive holds no file for attachment {index} of message {message_id}"
        ))
    })?;
    let r = inkluse_core::blob::BlobRef::from_proto(&r)?;
    let max = max_bytes.unwrap_or(cfg.limits.media_bytes);
    if r.size() > max {
        return Err(Fail::usage(format!(
            "the file is {} bytes, above the limit of {max} (--max-bytes)",
            r.size()
        )));
    }
    let store = store_for(cfg, &rk)?;
    let a = archive(cfg, &replica, &rk)?;
    if out == "-" {
        let mut stdout = std::io::stdout();
        if stdout.is_terminal() {
            return Err(Fail::usage(
                "refusing to write a file to a terminal; name --out <file>",
            ));
        }
        // Checked in full before a byte goes out.
        let mut buf = Vec::new();
        read_blob(store.as_ref(), &r, &mut buf)?;
        stdout
            .write_all(&buf)
            .and_then(|_| stdout.flush())
            .map_err(|e| Fail::io("standard output", e))?;
        return Ok(Code::Ok);
    }
    let path = Path::new(out);
    write_new_file(path, |f| {
        read_blob(store.as_ref(), &r, f).map_err(Fail::from)
    })?;
    let doc = json!({
        "archive": a, "message": message_id, "index": index, "bytes": r.size(), "file": out,
    });
    emit(j, "media", doc, |d| pairs(d, &["file", "bytes"]));
    Ok(Code::Ok)
}

/// Writes a file that must not exist through a temporary one beside it,
/// which is removed when `fill` fails.
fn write_new_file(path: &Path, fill: impl FnOnce(&mut std::fs::File) -> Result<()>) -> Result<()> {
    if path.exists() {
        return Err(Fail::usage(format!("{} exists already", path.display())));
    }
    let tmp = path.with_file_name(format!(
        ".{}.partial-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        hex_encode(&inkluse_core::primitives::os_random::<6>())
    ));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| Fail::io(tmp.display(), e))?;
    let done = fill(&mut f).and_then(|_| {
        f.sync_all().map_err(|e| Fail::io(tmp.display(), e))?;
        std::fs::rename(&tmp, path).map_err(|e| Fail::io(path.display(), e))
    });
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

pub fn verify(
    cfg: &Config,
    j: bool,
    chains: bool,
    blobs: bool,
    sample: Option<usize>,
    orphans: bool,
) -> Result<Code> {
    if !chains && !blobs {
        return Err(Fail::usage(
            "say what to verify: --chains, --blobs, or both",
        ));
    }
    let mut ok = true;
    let mut doc = json!({"chains": Value::Null, "blobs": Value::Null});
    if chains {
        let oa = vault::anchor(cfg)?;
        let store = vault::open(cfg, &vault::location(cfg)?, &oa)?;
        let memory = vault::memory(cfg, &oa)?;
        let mut reader = Reader::new(
            ReaderConfig {
                owner_anchor: oa,
                keys: Vec::new(),
                floor: memory.directory(),
                page_size: cfg.page_size,
            },
            None,
        )?;
        let report = reader.sync(
            store.as_ref(),
            &mut NullConsumer::default(),
            &cfg.thresholds,
            inkluse_client::now_ms(),
        )?;
        ok &= report.findings.is_empty();
        doc["chains"] = json!({
            "directory_version": report.directory_version,
            "redactions": report.redactions,
            "records_seen": report.records_seen,
            "entries": report.entries,
            "findings": report.findings,
            "devices": report.devices,
        });
    }
    if blobs {
        let (replica, rk) = open_copy(cfg)?;
        let store = store_for(cfg, &rk)?;
        let refs = replica.media_blobs()?;
        let check = verify_blobs(store.as_ref(), &refs, sample.unwrap_or(0), cfg.page_size)?;
        ok &=
            check.missing.is_empty() && check.mismatched.is_empty() && check.fetched_bad.is_empty();
        let mut v = serde_json::to_value(&check).expect("serializable");
        if !orphans {
            v["orphans"] = json!(check.orphans.len());
        }
        doc["blobs"] = v;
        doc["archive"] = archive(cfg, &replica, &rk)?;
    }
    emit(j, "verify", doc, |d| {
        let mut s = String::new();
        if !d["chains"].is_null() {
            s.push_str(&format!(
                "chains: directory {}, {} records, {} entries, {} findings\n",
                d["chains"]["directory_version"],
                d["chains"]["records_seen"],
                d["chains"]["entries"],
                d["chains"]["findings"].as_array().map_or(0, Vec::len)
            ));
            for f in d["chains"]["findings"].as_array().into_iter().flatten() {
                s.push_str(&format!("finding: {}\n", output::cell(f)));
            }
        }
        if !d["blobs"].is_null() {
            let b = &d["blobs"];
            let n = |k: &str| {
                b[k].as_array()
                    .map_or_else(|| b[k].clone(), |a| json!(a.len()))
            };
            s.push_str(&format!(
                "blobs: {} referenced, {} missing, {} mismatched, {} fetched and checked, {} bad, {} orphans\n",
                b["referenced"], n("missing"), n("mismatched"), b["fetched_ok"], n("fetched_bad"), n("orphans")
            ));
        }
        s
    });
    Ok(if ok { Code::Ok } else { Code::Unverified })
}

/// A file name safe in any directory: no separators, no control
/// characters, no leading dot, at most 100 characters.
fn safe_name(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | ':' | '\0') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim_start_matches(['.', ' ']).trim_end();
    let short: String = trimmed.chars().take(100).collect();
    if short.is_empty() {
        "file".into()
    } else {
        short
    }
}

pub fn export(cfg: &Config, j: bool, dir: &Path) -> Result<Code> {
    if dir.exists()
        && std::fs::read_dir(dir)
            .map_err(|e| Fail::io(dir.display(), e))?
            .next()
            .is_some()
    {
        return Err(Fail::usage(format!("{} is not empty", dir.display())));
    }
    let (replica, rk) = open_copy(cfg)?;
    let store = store_for(cfg, &rk)?;
    let mkdir = |d: &Path| {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(d)
            .map_err(|e| Fail::io(d.display(), e))
    };
    mkdir(&dir.join("chats"))?;
    replica.export_views(&dir.join("archive.sqlite"))?;
    let everything = ReplicaFilter::everything();
    let (mut messages, mut files, mut missing) = (0u64, 0u64, 0u64);
    let chats = replica.chats(&ReplicaFilter::default())?;
    for chat in &chats {
        let name = safe_name(&chat.id);
        let mut lines = Vec::new();
        let mut page = replica.read(&chat.id, Around::Oldest, 0, 500, &everything)?;
        while !page.is_empty() {
            let last = page.last().expect("non-empty").id;
            for m in &page {
                lines.extend_from_slice(message(m).to_string().as_bytes());
                lines.push(b'\n');
                messages += 1;
                for idx in 0..m.attachments {
                    let Some(r) = replica.attachment_blob(m.id, idx)? else {
                        missing += 1;
                        continue;
                    };
                    let r = inkluse_core::blob::BlobRef::from_proto(&r)?;
                    let file_name = replica
                        .sql(
                            &format!(
                                "SELECT file_name FROM attachments WHERE message = {} AND idx = {idx}",
                                m.id
                            ),
                            &sql_limits(cfg),
                        )?
                        .rows
                        .first()
                        .and_then(|r| r.first())
                        .and_then(Value::as_str)
                        .map(safe_name)
                        .unwrap_or_else(|| "file".into());
                    let media_dir = dir.join("media").join(&name);
                    mkdir(&media_dir)?;
                    let path = media_dir.join(format!("{}-{idx}-{file_name}", m.id));
                    write_new_file(&path, |f| {
                        read_blob(store.as_ref(), &r, f).map_err(Fail::from)
                    })?;
                    files += 1;
                }
            }
            page = replica.read(&chat.id, Around::Message(last), 0, 500, &everything)?;
            page.retain(|m| m.id != last);
        }
        let path = dir.join("chats").join(format!("{name}.jsonl"));
        write_new_file(&path, |f| {
            f.write_all(&lines).map_err(|e| Fail::io(path.display(), e))
        })?;
    }
    let doc = json!({
        "archive": archive(cfg, &replica, &rk)?,
        "dir": dir, "chats": chats.len(), "messages": messages,
        "media_files": files, "media_missing": missing,
    });
    emit(j, "export", doc, |d| {
        archive_line(&d["archive"])
            + &pairs(
                d,
                &["dir", "chats", "messages", "media_files", "media_missing"],
            )
    });
    Ok(Code::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_and_time_parse_agree() {
        for t in [
            "2026-12-01T00:00:00Z",
            "2024-02-29T23:59:59Z",
            "1969-12-31T23:59:59Z",
        ] {
            assert_eq!(iso(crate::time::parse(t).unwrap()), t);
        }
    }

    #[test]
    fn hostile_file_names_stay_in_their_directory() {
        for n in ["../../etc/passwd", "..", "a/b\\c", "\u{0}x", ".hidden"] {
            let s = safe_name(n);
            assert!(
                !s.contains('/') && !s.contains('\\') && !s.starts_with('.'),
                "{s}"
            );
        }
    }
}
