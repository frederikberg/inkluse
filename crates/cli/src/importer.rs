//! The importer on a computer: `import <folder>`, the same run the phone
//! apps make, over a Signal backup folder on this computer, as a device of
//! the archive `init --importer` enrolled; `signal-key derive`; and `debug
//! changed`, which names the fields behind a tripped breaker.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use inkluse_client::reader::{
    Consumer, ConsumerError, EntryContent, Reader, ReaderConfig, VerifiedEntry, VerifiedRedaction,
};
use inkluse_client::store::Store;
use inkluse_core::keys::DeviceId;
use inkluse_core::proto::{self, LocalRef, RawKind};
use inkluse_core::record::Position;
use inkluse_core::text::{TextKind, decode, encode};
use inkluse_import::{
    ImportOptions, Importer, Keys, Mode, Reason, RunOutcome, RunResult, StoreRequest,
};
use inkluse_model::descriptor::short_name;
use inkluse_model::table::{self, Table};
use prost::Message;
use prost_reflect::{DynamicMessage, MessageDescriptor, ReflectMessage, Value as Field};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::config::Config;
use crate::fail::{Code, Fail, Result};
use crate::output::{emit, emit_beside, pairs, table as rows_table};
use crate::secret::{Place, prompt};
use crate::vault::{self, Location};

/// Every default of an import run: the file the phone apps bundle too.
const SETTINGS: &str = include_str!("../../../config/import.json5");

/// The program as it names itself in the records it writes.
const SOFTWARE: &str = concat!("inkluse ", env!("CARGO_PKG_VERSION"));

/// This computer's device key, readable by its owner only.
pub fn device_key_path(cfg: &Config) -> PathBuf {
    cfg.import_dir().join("device.key")
}

/// Signal's backup key from `--signal-key-from` or `signal_key_from`.
fn signal_key(cfg: &Config, from: Option<&str>) -> Result<Zeroizing<Vec<u8>>> {
    let spec = from.or(cfg.signal_key_from.as_deref()).ok_or_else(|| {
        Fail::usage(
            "set `signal_key_from` in the configuration or pass --signal-key-from; \
             `inkluse signal-key derive` makes Signal's backup key from its recovery key",
        )
    })?;
    let text = Place::parse(spec, "signal_key_from")?.read("Signal's backup key")?;
    decode(TextKind::SignalBackupKey, &text).map_err(|e| {
        Fail::usage(format!(
            "Signal's backup key does not read ({e}): expected inkluse-signal-backup-key-1.…"
        ))
    })
}

pub struct ImportArgs<'a> {
    pub folder: &'a Path,
    pub check: bool,
    pub past_breaker: bool,
    pub signal_key_from: Option<&'a str>,
}

pub fn import(cfg: &Config, j: bool, args: &ImportArgs<'_>) -> Result<Code> {
    let device_key = device_key_path(cfg);
    let device_secret = Zeroizing::new(std::fs::read(&device_key).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Fail::usage(
                "this computer is not a device of the archive: `inkluse init --importer` makes \
                 an archive this computer imports into",
            )
        } else {
            Fail::io(device_key.display(), e)
        }
    })?);
    let signal_key = signal_key(cfg, args.signal_key_from)?;
    let rk_text = vault::read_key_text(cfg)?;
    let rk = vault::parse_read_key(&rk_text)?;
    let oa = rk.owner_anchor;
    if cfg.anchor.is_some() && vault::anchor(cfg)? != oa {
        return Err(Fail::usage(
            "this computer is configured for another archive than the read key's",
        ));
    }
    let loc = vault::location_for(cfg, &rk)?;
    if !args.folder.is_dir() {
        return Err(Fail::usage(format!(
            "{} is not a folder: name Signal's backup folder (the one holding SignalBackups)",
            args.folder.display()
        )));
    }
    // A computer imports into its full local copy, which decides as a
    // phone's index does and holds nothing in clear.
    let mut replica = crate::read::open_local(cfg, &rk)?;
    let importer = Importer::new(&cfg.import_dir(), SETTINGS, SOFTWARE)
        .map_err(|e| Fail::error(e.to_string()))?;
    let open = |req: StoreRequest<'_>| -> inkluse_client::Result<Box<dyn Store>> {
        Ok(match &loc {
            Location::Http(url) => {
                let s = vault::http(cfg, url, &oa)
                    .map_err(|f| inkluse_client::Error::Transport(f.message))?
                    .with_cancel(req.cancel);
                s.set_io_timeouts(req.io_timeouts);
                Box::new(s)
            }
            Location::Folder(dir) => Box::new(
                vault::folder(dir, &oa).map_err(|f| inkluse_client::Error::Transport(f.message))?,
            ),
        })
    };
    let mode = if args.check {
        Mode::Check
    } else {
        Mode::Import(ImportOptions {
            // A computer's network is never metered for the import.
            metered_ok: true,
            budget: None,
            past_breaker: args.past_breaker,
            skip_disappearing: false,
        })
    };
    let outcome = importer
        .run_on(
            &mut replica,
            &Keys {
                read_key: &rk_text,
                device_secret: &device_secret,
                signal_backup_key: &signal_key,
            },
            inkluse_signal_backup::PathSource::new(args.folder),
            &open,
            &(),
            mode,
        )
        .map_err(|e| match e {
            inkluse_import::Error::Store(c) => Fail::from(c),
            other => Fail::error(other.to_string()),
        })?;
    if cfg.anchor.is_none() {
        cfg.write_archive(
            cfg.vault.is_none().then_some(rk.vault.as_str()),
            &encode(TextKind::OwnerAnchor, &oa)?,
        )?;
    }
    let doc = outcome_doc(&outcome, args.check);
    emit(j, "import", doc, outcome_table);
    Ok(exit_code(&outcome))
}

fn exit_code(o: &RunOutcome) -> Code {
    match (o.result, o.reason) {
        (RunResult::Ok | RunResult::OkMediaWaiting | RunResult::Waiting, _) => Code::Ok,
        (_, Some(Reason::SignedOut)) => Code::NotSignedIn,
        (_, Some(Reason::RotatedElsewhere)) => Code::OldReadKey,
        (RunResult::Failed, _) => Code::Failed,
        (RunResult::Unfinished, _) => Code::Error,
    }
}

fn snake<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).expect("serializable")
}

fn outcome_doc(o: &RunOutcome, check: bool) -> Value {
    let r = &o.report;
    json!({
        "check": check,
        "result": snake(&o.result),
        "reason": o.reason.as_ref().map(snake),
        "report": {
            "snapshot_written_at_ms": r.snapshot_written_at_ms,
            "signal_version": r.signal_version,
            "messages_new": r.messages_new,
            "messages_changed": r.messages_changed,
            "observations_written": r.observations_written,
            "media_uploaded": r.media_uploaded,
            "bytes_sent": r.bytes_sent,
            "media_not_on_phone": r.media_not_on_phone,
            "media_waiting_for_signal": r.media_waiting_for_signal,
            "media_missing": r.media_missing,
            "media_damaged": r.media_damaged,
            "media_refused": r.media_refused,
            "frames_refused": r.frames_refused,
            "unknown_field_kinds": r.unknown_field_kinds,
            "account_changed": r.account_changed,
            "breaker": r.breaker.map(|b| json!({"known": b.known, "changed": b.changed})),
            "first_look": r.first_look.as_ref().map(|f| json!({
                "messages": f.messages,
                "chats": f.chats,
                "first_message_at_ms": f.first_message_at_ms,
                "last_message_at_ms": f.last_message_at_ms,
                "attachments": f.attachments,
                "attachment_bytes": f.attachment_bytes,
                "attachments_not_on_phone": f.attachments_not_on_phone,
                "signal_backup_bytes": f.signal_backup_bytes,
                "disappearing_chats": f.disappearing_chats,
                "disappearing_messages": f.disappearing_messages,
            })),
        },
        // Content-free by construction: rules, kinds and counts.
        "diagnostic": o.diagnostic.as_deref().map(|d| {
            serde_json::from_str::<Value>(d).unwrap_or_else(|_| Value::String(d.to_owned()))
        }),
    })
}

fn outcome_table(d: &Value) -> String {
    let mut s = pairs(d, &["result", "reason"]);
    s.push_str(&pairs(
        &d["report"],
        &[
            "signal_version",
            "messages_new",
            "messages_changed",
            "observations_written",
            "media_uploaded",
            "media_not_on_phone",
            "media_waiting_for_signal",
            "media_missing",
            "media_damaged",
            "media_refused",
            "frames_refused",
            "unknown_field_kinds",
        ],
    ));
    if let Some(f) = d["report"]["first_look"].as_object() {
        for (k, v) in f {
            s.push_str(&format!("first_look.{k}: {v}\n"));
        }
    }
    if let Some(b) = d["report"]["breaker"].as_object() {
        s.push_str(&format!(
            "{} of {} known messages look changed since the last import. That usually means \
             Signal changed something this version does not know yet: `inkluse debug changed` \
             names the fields; `inkluse import --past-breaker` imports this backup anyway.\n",
            b["changed"], b["known"]
        ));
    }
    let count = |k: &str| d["report"][k].as_u64().filter(|n| *n > 0);
    if let Some(n) = count("frames_refused") {
        let frames = if n == 1 { "frame" } else { "frames" };
        s.push_str(&format!(
            "{n} {frames} of Signal's backup could not be read and are left out of the archive; \
             the diagnostic names their rules. Update inkluse: the next import reads them from \
             Signal's next backup.\n"
        ));
    }
    if let Some(n) = count("media_refused") {
        let files = if n == 1 { "attachment" } else { "attachments" };
        s.push_str(&format!(
            "The vault refused {n} {files}; the next import tries them again.\n"
        ));
    }
    if d["report"]["unknown_field_kinds"]
        .as_u64()
        .is_some_and(|n| n > 0)
    {
        s.push_str(
            "Signal is newer than this version knows: fields it does not know were left out. \
             Update inkluse.\n",
        );
    }
    if !d["diagnostic"].is_null() {
        s.push_str(&format!(
            "diagnostic (names rules and counts, no content): {}\n",
            d["diagnostic"]
        ));
    }
    s
}

/// `signal-key derive`: Signal's recovery key from `from` (or the
/// terminal), its backup key into `to`.
pub fn signal_key_derive(j: bool, from: Option<&str>, to: &str) -> Result<Code> {
    let sink = Place::parse(to, "--to")?;
    let recovery = match from {
        Some(spec) => Place::parse(spec, "--from")?.read("Signal's recovery key")?,
        None => prompt("Signal's recovery key (64 letters and digits)").map_err(|f| {
            Fail::new(
                f.code,
                format!(
                    "{}; pass --from to name where the recovery key comes from",
                    f.message
                ),
            )
        })?,
    };
    let key = inkluse_signal_backup::BackupKey::from_recovery_key(&recovery)
        .map_err(|e| Fail::usage(format!("Signal's recovery key: {e}")))?;
    let text = Zeroizing::new(encode(TextKind::SignalBackupKey, key.as_bytes())?);
    sink.write("Signal's backup key", &text)?;
    emit_beside(
        j,
        "signal-key",
        json!({"written": true}),
        sink == Place::Std,
        |_| "Signal's backup key went to where --to named; the recovery key was not kept.\n".into(),
    );
    Ok(Code::Ok)
}

/// One message observation as `debug changed` compares it.
struct Seen {
    device: DeviceId,
    position: Position,
    snapshot: String,
    observed_at_ms: i64,
    raw_kind: i32,
    raw: Vec<u8>,
    refs: Vec<LocalRef>,
}

/// Collects message observations by message and the import reports.
#[derive(Default)]
struct Collect {
    messages: BTreeMap<Vec<u8>, Vec<Seen>>,
    reports: Vec<(DeviceId, Position, proto::ImportReport)>,
}

impl Consumer for Collect {
    fn entry(&mut self, e: &VerifiedEntry<'_>) -> std::result::Result<(), ConsumerError> {
        let EntryContent::Opened(bytes) = e.content else {
            return Ok(());
        };
        match proto::Entry::decode(bytes)?.kind {
            Some(proto::entry::Kind::Observation(o)) => {
                if let Ok(Some(key)) = inkluse_model::message_key(&o) {
                    self.messages.entry(key.to_vec()).or_default().push(Seen {
                        device: e.device,
                        position: e.position,
                        snapshot: o.snapshot.clone(),
                        observed_at_ms: o.observed_at_ms,
                        raw_kind: o.raw_kind,
                        raw: o.raw.to_vec(),
                        refs: o.refs,
                    });
                }
            }
            Some(proto::entry::Kind::ImportReport(r)) => {
                self.reports.push((e.device, e.position, r));
            }
            _ => {}
        }
        Ok(())
    }

    fn sealed(&mut self, _: &DeviceId, _: Position) -> std::result::Result<(), ConsumerError> {
        Ok(())
    }

    fn redaction(&mut self, _: &VerifiedRedaction) -> std::result::Result<(), ConsumerError> {
        Ok(())
    }

    fn retract(
        &mut self,
        device: &DeviceId,
        after: Option<Position>,
    ) -> std::result::Result<(), ConsumerError> {
        let gone = |d: &DeviceId, p: &Position| d == device && after.is_none_or(|a| *p > a);
        for seen in self.messages.values_mut() {
            seen.retain(|s| !gone(&s.device, &s.position));
        }
        self.reports.retain(|(d, p, _)| !gone(d, p));
        Ok(())
    }

    fn commit(&mut self, _: &[u8]) -> std::result::Result<(), ConsumerError> {
        Ok(())
    }
}

/// The stable id a local reference of `refs` resolved to, encoded.
fn resolved(refs: &[LocalRef], kind: proto::LocalRefKind, v: &Field) -> Value {
    let one = |n: u64| -> Value {
        refs.iter()
            .find(|r| r.kind == kind as i32 && r.local_id == n)
            .and_then(|r| r.stable.as_ref())
            .map_or(json!(n), |s| json!(s.encode_to_vec()))
    };
    match v {
        Field::U64(n) => one(*n),
        Field::U32(n) => one(u64::from(*n)),
        Field::List(l) => Value::Array(l.iter().map(|x| resolved(refs, kind, x)).collect()),
        other => json!(format!("{other:?}")),
    }
}

/// Adds to `out` the path of every field in which `a` and `b` differ, as
/// `Message.number` with the field's name, leaving out what the table
/// already treats as volatile; a reference differs only when it resolves
/// to another stable id.
fn differ(
    table: &Table,
    md: &MessageDescriptor,
    (a, refs_a): (&DynamicMessage, &[LocalRef]),
    (b, refs_b): (&DynamicMessage, &[LocalRef]),
    out: &mut BTreeSet<(String, String)>,
) {
    let name = short_name(md).to_owned();
    for f in md.fields() {
        if table.is_volatile(&name, f.number()) || (!a.has_field(&f) && !b.has_field(&f)) {
            continue;
        }
        let (va, vb) = (a.get_field(&f), b.get_field(&f));
        let same = match (table.ref_kind(&name, f.number()), f.kind().as_message()) {
            (Some(kind), _) => resolved(refs_a, kind, &va) == resolved(refs_b, kind, &vb),
            (None, Some(inner)) if !f.is_map() => match (va.as_ref(), vb.as_ref()) {
                (Field::Message(x), Field::Message(y)) if a.has_field(&f) && b.has_field(&f) => {
                    differ(table, inner, (x, refs_a), (y, refs_b), out);
                    true
                }
                (Field::List(x), Field::List(y)) if x.len() == y.len() => {
                    for (x, y) in x.iter().zip(y) {
                        if let (Field::Message(x), Field::Message(y)) = (x, y) {
                            differ(table, inner, (x, refs_a), (y, refs_b), out);
                        }
                    }
                    true
                }
                _ => false,
            },
            _ => va == vb,
        };
        if !same {
            out.insert((format!("{name}.{}", f.number()), f.name().to_owned()));
        }
    }
}

/// The field paths in which two observations of one message differ; `None`
/// when either does not decode.
fn changed_paths(table: &Table, older: &Seen, newer: &Seen) -> Option<BTreeSet<(String, String)>> {
    let kind = RawKind::try_from(newer.raw_kind).ok()?;
    if older.raw_kind != newer.raw_kind {
        return None;
    }
    let md = inkluse_model::walker::root(table, kind).ok()?;
    let a = DynamicMessage::decode(md.clone(), older.raw.as_slice()).ok()?;
    let b = DynamicMessage::decode(md.clone(), newer.raw.as_slice()).ok()?;
    let mut out = BTreeSet::new();
    differ(
        table,
        &a.descriptor(),
        (&a, &older.refs),
        (&b, &newer.refs),
        &mut out,
    );
    Some(out)
}

/// `debug changed`: for each message the breaker's sample holds, the field
/// paths that differ between its two newest observations. Never content.
pub fn debug_changed(cfg: &Config, j: bool) -> Result<Code> {
    let rk = vault::read_key(cfg)?;
    let oa = rk.owner_anchor;
    let store = vault::open(cfg, &vault::location_for(cfg, &rk)?, &oa)?;
    let mut memory = vault::memory(cfg, &oa)?;
    let floor = crate::read::floor(&mut memory, &rk)?;
    let mut reader = Reader::new(
        ReaderConfig {
            owner_anchor: oa,
            keys: rk.keys.clone(),
            floor,
            page_size: cfg.page_size,
        },
        None,
    )?;
    let mut seen = Collect::default();
    reader.sync(
        store.as_ref(),
        &mut seen,
        &cfg.thresholds,
        inkluse_client::now_ms(),
    )?;

    let tripped: Vec<&proto::ImportReport> = seen
        .reports
        .iter()
        .map(|(_, _, r)| r)
        .filter(|r| r.breaker.is_some())
        .collect();
    let sampled: BTreeSet<&str> = tripped.iter().map(|r| r.snapshot.as_str()).collect();
    let table = table::current();
    let mut counts: BTreeMap<(String, String), u64> = BTreeMap::new();
    let (mut messages, mut without_earlier, mut undecoded) = (0u64, 0u64, 0u64);
    for obs in seen.messages.values_mut() {
        if !obs.iter().any(|o| sampled.contains(o.snapshot.as_str())) {
            continue;
        }
        messages += 1;
        obs.sort_by_key(|o| o.observed_at_ms);
        let [.., older, newer] = obs.as_slice() else {
            without_earlier += 1;
            continue;
        };
        match changed_paths(table, older, newer) {
            Some(paths) => {
                for p in paths {
                    *counts.entry(p).or_default() += 1;
                }
            }
            None => undecoded += 1,
        }
    }
    let mut paths: Vec<Value> = counts
        .into_iter()
        .map(|((path, field), n)| json!({"path": path, "field": field, "messages": n}))
        .collect();
    paths.sort_by_key(|p| std::cmp::Reverse(p["messages"].as_u64()));
    let doc = json!({
        "breakers": tripped.iter().map(|r| {
            let b = r.breaker.as_ref().expect("filtered");
            json!({
                "snapshot_written_at_ms": r.snapshot_created_at_ms,
                "known": b.known_messages,
                "changed": b.changed_messages,
                "sample_size": b.sample_size,
            })
        }).collect::<Vec<_>>(),
        "messages": messages,
        "without_earlier": without_earlier,
        "undecoded": undecoded,
        "paths": paths,
    });
    emit(j, "debug-changed", doc, |d| {
        if d["breakers"].as_array().is_none_or(Vec::is_empty) {
            return "No import in the archive tripped the breaker.\n".into();
        }
        let mut s = format!(
            "{} sampled messages; the fields that differ from each one's previous observation:\n",
            d["messages"]
        );
        s.push_str(&rows_table(
            d["paths"].as_array().map(Vec::as_slice).unwrap_or(&[]),
            &["messages", "path", "field"],
        ));
        s.push_str(
            "A field that changes every night without meaning belongs on the volatile list \
             of spec/field-table.md.\n",
        );
        s
    });
    Ok(Code::Ok)
}
