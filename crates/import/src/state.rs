//! The import's files in the state directory, besides the writer and the
//! index:
//! - `import.json`: what the last runs left that the status needs and the
//!   next run continues from. It holds times, counts and tags, never a key
//!   or content;
//! - `passes.json`: how far the passes over the snapshot being imported got
//!   ([`Passes`]). It holds frame numbers and the scan's counts; the counts
//!   per chat, which name each chat by its identifier, are under a local seal
//!   of the read key. Never a key or content.
//!
//! Both are written with mode 0600. Neither ever stops a run: a value this
//! version does not know reads as none, a pass record that does not parse
//! or open is a fresh one, and a run-state file that does not parse is set
//! aside as `import.json.unreadable` and rebuilt from the writer and the
//! index.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use inkluse_client::clocks::{Level, Thresholds};
use inkluse_client::store::Quota;
use inkluse_core::keys::ReaderKey;
use inkluse_core::local::{IMPORT_CHATS, open_local, seal_local};
use inkluse_core::text::{b64url_decode, b64url_encode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::{Breaker, Error, Reason, RunResult};

const FILE: &str = "import.json";
const PASSES: &str = "passes.json";
/// Where a run-state file that does not parse is set aside.
const UNREADABLE: &str = "import.json.unreadable";

/// A value this version cannot read, as an unknown reason's name, reads as
/// none.
fn lenient<'de, D: Deserializer<'de>, T: DeserializeOwned>(d: D) -> Result<Option<T>, D::Error> {
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.and_then(|v| serde_json::from_value(v).ok()))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct State {
    /// When the first run of this state directory began.
    pub first_run_ms: Option<i64>,
    /// The wall time of this device's newest checkpoint.
    pub phone_clock_ms: Option<i64>,
    /// When Signal wrote the newest snapshot whose text is archived.
    pub source_clock_ms: Option<i64>,
    #[serde(default, deserialize_with = "lenient")]
    pub last_result: Option<RunResult>,
    #[serde(default, deserialize_with = "lenient")]
    pub last_reason: Option<Reason>,
    #[serde(default)]
    pub waiting: Waiting,
    /// A tripped breaker, until a run passes it or a later snapshot does not
    /// trip it.
    #[serde(default, deserialize_with = "lenient")]
    pub breaker: Option<Tripped>,
    /// Hex of the tag of the snapshot whose media phase ended for good.
    pub media_done: Option<String>,
    /// Hex of the backup id of the last snapshot read.
    pub account: Option<String>,
    /// The `ImportResult` the last closing checkpoint carried.
    pub last_import: Option<i32>,
    /// Frames the reader refused in the last snapshot whose scan went
    /// through.
    #[serde(default)]
    pub frames_left_out: u64,
    /// Runs in a row that ended on their budget without getting further.
    #[serde(default)]
    pub stalled_runs: u32,
    /// The newest diagnostic a run made, until a run ends ok with nothing
    /// left out.
    #[serde(default)]
    pub diagnostic: Option<String>,
    /// The state only the person can end that stands, and since when.
    #[serde(default, deserialize_with = "lenient")]
    pub needs_you: Option<NeedsYou>,
    /// What the vault said when the last run ended on a full archive.
    #[serde(default, deserialize_with = "lenient")]
    pub archive_full: Option<ArchiveFull>,
}

/// The vault's answer that ended a run with [`Reason::ArchiveFull`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveFull {
    /// The vault's code: `quota_exceeded` or `storage_full`.
    pub code: String,
    /// The archive's bytes against its quota, read from the vault after a
    /// `quota_exceeded`; none when the vault could not say.
    #[serde(default, with = "quota")]
    pub room: Option<Quota>,
}

/// [`Quota`] as `import.json` keeps it.
mod quota {
    use inkluse_client::store::Quota;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct Kept {
        used_bytes: u64,
        quota_bytes: u64,
    }

    pub fn serialize<S: Serializer>(q: &Option<Quota>, s: S) -> Result<S::Ok, S::Error> {
        q.map(|q| Kept {
            used_bytes: q.used_bytes,
            quota_bytes: q.quota_bytes,
        })
        .serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Quota>, D::Error> {
        Ok(Option::<Kept>::deserialize(d)?.map(|k| Quota {
            used_bytes: k.used_bytes,
            quota_bytes: k.quota_bytes,
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NeedsYou {
    pub reason: Reason,
    pub since_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Tripped {
    /// Hex of the snapshot's tag: `past_breaker` applies to it alone.
    pub tag: String,
    pub numbers: Breaker,
}

/// What waits for a later run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiting {
    pub messages: u64,
    pub media_bytes: u64,
    /// Of `media_bytes`, what waits for Signal to finish its backup.
    pub media_bytes_for_signal: u64,
}

/// The status of [`crate::Importer::status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalStatus {
    /// The time of this device's newest checkpoint: every run moves it.
    pub phone_clock_ms: Option<i64>,
    /// When Signal wrote the newest snapshot whose text is archived.
    pub source_clock_ms: Option<i64>,
    pub last_result: Option<RunResult>,
    pub reason: Option<Reason>,
    pub waiting: Waiting,
    /// Set while a tripped breaker stands.
    pub breaker: Option<Breaker>,
    /// Frames of Signal's backup the reader refused and the archive lacks,
    /// in the last snapshot read through.
    pub frames_left_out: u64,
    /// The newest diagnostic a run made: kept until a run ends ok with
    /// nothing left out, so that it can be shared after the app was ended.
    pub diagnostic: Option<String>,
    /// Each clock against the judge's thresholds at the status's time; none
    /// before the first run.
    pub phone_clock_level: Option<Level>,
    pub source_clock_level: Option<Level>,
    /// Set while the status's reason is [`Reason::ArchiveFull`].
    pub archive_full: Option<ArchiveFull>,
    pub notify: NotifyTimes,
}

/// Why the source clock may stop moving, and so which text the source-stale
/// notification says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceStale {
    /// The last run found no backup newer than the archived one: "Signal has
    /// not written a backup since …".
    NoNewBackup,
    /// The last run did not get through a backup it could read, or did not
    /// get to reading one: "Inkluse has not archived Signal's backup since
    /// …", with the run's reason.
    ImportBehind,
}

/// When each notification is due. The app schedules what it says.
///
/// Each notification is due at its time and again every `repeat_every_ms`
/// after it, for as long as the status names it; a time already past is due
/// now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotifyTimes {
    /// The archived backup is older than the alarm threshold; what the
    /// notification says is `source_stale`.
    pub source_stale_at_ms: Option<i64>,
    pub source_stale: SourceStale,
    /// No run has closed for the alarm threshold.
    pub not_running_at_ms: Option<i64>,
    /// A state only the person can end.
    pub needs_you: Option<Reason>,
    /// When `needs_you` began to stand: it is due at once from then.
    pub needs_you_at_ms: Option<i64>,
    pub repeat_every_ms: i64,
    /// How long after the newest setup step the app reminds the person of a
    /// setup left unfinished.
    pub setup_reminder_after_ms: i64,
}

/// How far the passes over one snapshot got: what a run that ended on its
/// budget leaves for the next, so that the scan and the text pass continue
/// at the frame where they stopped. It belongs to the snapshot whose `main`
/// ends in `tag`, read under the field tables and the option it names; a
/// run that reads anything else starts its passes again. Frame numbers count
/// the frames after the `BackupInfo`, from 0.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Passes {
    /// Hex of the snapshot's tag.
    pub tag: String,
    /// The current field table's version, then the earlier ones'.
    pub tables: Vec<u32>,
    pub skip_disappearing: bool,
    /// Frames the scan counted.
    pub scanned: u64,
    /// The scan went through and its pass verified.
    pub scan_done: bool,
    pub scan: ScanCounts,
    /// The frames that name a file, ascending; complete once `listed`.
    pub file_frames: Vec<u64>,
    pub listed: bool,
    /// A run went past the breaker for this snapshot.
    pub past_breaker: bool,
    /// Frames the text pass went through.
    pub texted: u64,
    /// Observations the text pass wrote, over every run.
    pub written: u64,
    /// `scan.chats` and `scan.disappearing_chats`, sealed: base64url of a
    /// 32-byte salt, a 24-byte nonce and their JSON under XChaCha20-Poly1305
    /// with the newest generation's `LC` for that salt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chats: Option<String>,
}

/// What the scan counts over a snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ScanCounts {
    pub messages_new: u64,
    /// Known messages with a new observation.
    pub messages_changed: u64,
    /// Observations written again because a later field table names a field
    /// they carry that an earlier one removed: neither new nor changed.
    #[serde(default)]
    pub renamed: u64,
    /// New observations of anything but messages.
    pub other_new: u64,
    pub known: u64,
    pub messages: u64,
    pub disappearing_messages: u64,
    /// Sealed into [`Passes::chats`] when written.
    #[serde(default, skip_serializing)]
    pub disappearing_chats: BTreeSet<String>,
    /// Stripped field paths of fields this version does not know.
    pub unknown: BTreeMap<String, u64>,
    /// Frames the model refused, by rule.
    pub failed: BTreeMap<String, u64>,
    /// What was left out, by kind and then by reason.
    pub skipped: BTreeMap<String, BTreeMap<String, u64>>,
    /// By the chat's key (its stable identifier's text form). Sealed into
    /// [`Passes::chats`] when written.
    #[serde(default, skip_serializing)]
    pub chats: BTreeMap<String, ChatLine>,
}

/// What [`Passes::chats`] seals.
#[derive(Serialize, Deserialize)]
struct Chats {
    chats: BTreeMap<String, ChatLine>,
    disappearing_chats: BTreeSet<String>,
}

/// One chat as the report counts it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ChatLine {
    pub messages: u64,
    pub first_sent_ms: Option<i64>,
    pub last_sent_ms: Option<i64>,
    pub timed: u64,
    pub skipped_by_policy: u64,
}

impl Passes {
    /// The record in the state directory, if it belongs to `tag` read under
    /// `tables` and `skip_disappearing` and its counts per chat open under
    /// `key`; a fresh one for it otherwise. A record written before the
    /// counts per chat were sealed holds them in clear and is read as it is.
    pub fn load(
        dir: &Path,
        tag: &str,
        tables: Vec<u32>,
        skip_disappearing: bool,
        key: &ReaderKey,
    ) -> Result<Passes, Error> {
        let kept = match load_json::<Passes>(dir, PASSES) {
            Ok(kept) => kept,
            Err(Unloaded::Unparsable) => None,
            Err(Unloaded::Io(e)) => return Err(e),
        };
        Ok(kept
            .filter(|p| {
                p.tag == tag && p.tables == tables && p.skip_disappearing == skip_disappearing
            })
            .and_then(|mut p| match p.chats.take() {
                None => Some(p),
                Some(sealed) => {
                    let c = open_chats(&sealed, key)?;
                    p.scan.chats = c.chats;
                    p.scan.disappearing_chats = c.disappearing_chats;
                    Some(p)
                }
            })
            .unwrap_or(Passes {
                tag: tag.to_owned(),
                tables,
                skip_disappearing,
                ..Passes::default()
            }))
    }

    /// Writes the record, its counts per chat sealed under `key`.
    pub fn save(&self, dir: &Path, key: &ReaderKey) -> Result<(), Error> {
        let chats = Chats {
            chats: self.scan.chats.clone(),
            disappearing_chats: self.scan.disappearing_chats.clone(),
        };
        let kept = Passes {
            chats: Some(seal_chats(&chats, key)),
            ..self.clone()
        };
        save_json(
            dir,
            PASSES,
            &serde_json::to_vec(&kept).expect("serializable"),
        )
    }

    /// Removes the record: what it says may not be relied on.
    pub fn forget(dir: &Path) -> Result<(), Error> {
        match fs::remove_file(dir.join(PASSES)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(Error::Storage(format!("{PASSES}: {}", e.kind())))
            }
            _ => Ok(()),
        }
    }
}

/// The counts per chat under a local seal of `key` (format §10.5).
fn seal_chats(chats: &Chats, key: &ReaderKey) -> String {
    let msg = Zeroizing::new(serde_json::to_vec(chats).expect("serializable"));
    b64url_encode(&seal_local(key, IMPORT_CHATS, &[], &msg))
}

/// The counts per chat `sealed` holds; none when they do not open under
/// `key` (the archive got a new key generation since, or an earlier version
/// sealed them otherwise) or do not parse.
fn open_chats(sealed: &str, key: &ReaderKey) -> Option<Chats> {
    let msg = open_local(key, IMPORT_CHATS, &[], &b64url_decode(sealed).ok()?).ok()?;
    serde_json::from_slice(&msg).ok()
}

/// Removes the import's files from `dir`.
pub(crate) fn forget(dir: &Path) -> Result<(), Error> {
    let files = [FILE, PASSES]
        .iter()
        .flat_map(|n| [n.to_string(), format!(".{n}.tmp")])
        .chain([UNREADABLE.to_owned()]);
    for f in files {
        match fs::remove_file(dir.join(&f)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(Error::Storage(format!("{f}: {}", e.kind())));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Why a state file was not loaded.
enum Unloaded {
    /// It cannot be read: the state directory's failure.
    Io(Error),
    /// It was read and does not parse.
    Unparsable,
}

fn load_json<T: DeserializeOwned>(dir: &Path, name: &str) -> Result<Option<T>, Unloaded> {
    match fs::read(dir.join(name)) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|_| Unloaded::Unparsable),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Unloaded::Io(Error::Storage(format!(
            "{name}: {}",
            e.kind()
        )))),
    }
}

/// Replaces `name` in `dir` with `bytes` atomically, readable by this user
/// alone.
fn save_json(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), Error> {
    let io = |e: std::io::Error| Error::Storage(format!("{name}: {}", e.kind()));
    let tmp = dir.join(format!(".{name}.tmp"));
    // A temporary file left by an ended process keeps its mode on open.
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(e)),
        _ => {}
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(io)?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(io)?;
    fs::rename(&tmp, dir.join(name)).map_err(io)?;
    fs::File::open(dir).and_then(|d| d.sync_all()).map_err(io)
}

impl State {
    /// The run state, for reading: one that does not parse reads as none.
    pub fn load(dir: &Path) -> Result<State, Error> {
        match load_json(dir, FILE) {
            Ok(s) => Ok(s.unwrap_or_default()),
            Err(Unloaded::Unparsable) => Ok(State::default()),
            Err(Unloaded::Io(e)) => Err(e),
        }
    }

    /// The run state, for a run that writes it: one that does not parse is
    /// set aside, and the state starts empty (`true`) for the caller to
    /// rebuild.
    pub fn load_to_write(dir: &Path) -> Result<(State, bool), Error> {
        match load_json(dir, FILE) {
            Ok(s) => Ok((s.unwrap_or_default(), false)),
            Err(Unloaded::Unparsable) => {
                fs::rename(dir.join(FILE), dir.join(UNREADABLE))
                    .map_err(|e| Error::Storage(format!("{FILE}: {}", e.kind())))?;
                Ok((State::default(), true))
            }
            Err(Unloaded::Io(e)) => Err(e),
        }
    }

    pub fn save(&self, dir: &Path) -> Result<(), Error> {
        save_json(
            dir,
            FILE,
            &serde_json::to_vec_pretty(self).expect("serializable"),
        )
    }

    /// The state only the person can end that the status names.
    fn standing(&self) -> Option<Reason> {
        let left_out = (self.frames_left_out > 0).then_some(Reason::FramesLeftOut);
        self.last_reason.filter(|r| r.needs_you()).or(left_out)
    }

    /// After a run's result and reason are set: the diagnostic it made, and
    /// since when a state only the person can end stands.
    pub fn ended(&mut self, result: RunResult, diagnostic: Option<String>, now_ms: i64) {
        let clean = matches!(result, RunResult::Ok | RunResult::OkMediaWaiting)
            && self.frames_left_out == 0;
        if diagnostic.is_some() || clean {
            self.diagnostic = diagnostic;
        }
        self.needs_you = match (self.standing(), self.needs_you) {
            (Some(r), Some(n)) if n.reason == r => Some(n),
            (Some(reason), _) => Some(NeedsYou {
                reason,
                since_ms: now_ms,
            }),
            (None, _) => None,
        };
    }

    /// An import that could not run for a reason of this phone.
    pub fn failed_locally(&mut self, reason: Reason, diagnostic: String, now_ms: i64) {
        self.first_run_ms.get_or_insert(now_ms);
        self.last_result = Some(RunResult::Failed);
        self.last_reason = Some(reason);
        self.ended(RunResult::Failed, Some(diagnostic), now_ms);
    }

    pub fn local_status(
        &self,
        t: &Thresholds,
        repeat_every_ms: i64,
        setup_reminder_after_ms: i64,
        now_ms: i64,
    ) -> LocalStatus {
        let reason = self.last_reason;
        // An ok run read through the newest backup or found it archived; a
        // waiting one found none newer.
        let source_stale = match self.last_result {
            None | Some(RunResult::Ok | RunResult::OkMediaWaiting | RunResult::Waiting) => {
                SourceStale::NoNewBackup
            }
            Some(RunResult::Unfinished | RunResult::Failed) => SourceStale::ImportBehind,
        };
        // A clock is stale once older than the alarm threshold: the moment
        // the judge's level for it turns to alarm. Before any checkpoint or
        // archived snapshot, the clock is the first run's start, as the
        // judge takes the enrolment time.
        let clock = |c: Option<i64>| c.or(self.first_run_ms);
        let alarm_at = |c: Option<i64>| clock(c).map(|c| c + t.alarm_ms);
        let level = |c: Option<i64>| clock(c).map(|c| t.level(c, now_ms).into());
        let needs_you = self.standing();
        LocalStatus {
            phone_clock_ms: self.phone_clock_ms,
            source_clock_ms: self.source_clock_ms,
            last_result: self.last_result,
            reason,
            waiting: self.waiting,
            breaker: self.breaker.as_ref().map(|b| b.numbers),
            frames_left_out: self.frames_left_out,
            diagnostic: self.diagnostic.clone(),
            phone_clock_level: level(self.phone_clock_ms),
            source_clock_level: level(self.source_clock_ms),
            archive_full: self
                .archive_full
                .clone()
                .filter(|_| reason == Some(Reason::ArchiveFull)),
            notify: NotifyTimes {
                source_stale_at_ms: alarm_at(self.source_clock_ms),
                source_stale,
                not_running_at_ms: alarm_at(self.phone_clock_ms),
                needs_you,
                // A state directory written before the time was kept: the
                // state stands since the last checkpoint at the latest.
                needs_you_at_ms: needs_you.map(|r| match self.needs_you {
                    Some(n) if n.reason == r => n.since_ms,
                    _ => self.phone_clock_ms.or(self.first_run_ms).unwrap_or(now_ms),
                }),
                repeat_every_ms,
                setup_reminder_after_ms,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> ReaderKey {
        ReaderKey::from_bytes(1, [byte; 64]).unwrap()
    }

    /// `passes.json` of version 0.2 into `dir`, and the record it holds.
    fn frozen(dir: &Path) -> Passes {
        let text = include_str!("../tests/fixtures/state-0.2/passes.json");
        fs::write(dir.join(PASSES), text).unwrap();
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn a_pass_record_of_version_0_2_is_continued_and_written_with_its_chats_sealed() {
        let dir = tempfile::tempdir().unwrap();
        let old = frozen(dir.path());
        assert!(old.scan_done && !old.scan.chats.is_empty());
        let load = |k: &ReaderKey| {
            Passes::load(
                dir.path(),
                &old.tag,
                old.tables.clone(),
                old.skip_disappearing,
                k,
            )
            .unwrap()
        };
        let read = load(&key(1));
        assert_eq!(read, old);

        read.save(dir.path(), &key(1)).unwrap();
        let text = fs::read_to_string(dir.path().join(PASSES)).unwrap();
        for chat in old.scan.chats.keys() {
            assert!(!text.contains(chat.as_str()), "{chat} in clear");
        }
        assert_eq!(load(&key(1)), old);
        // Under another generation's key the counts per chat do not open:
        // the passes start again.
        let fresh = load(&key(2));
        assert!(!fresh.scan_done && fresh.scan.chats.is_empty());
    }

    /// Version 0.2.1 sealed the counts per chat with one cipher; this one
    /// does not open them and starts the passes again, under the same key.
    #[test]
    fn a_pass_record_of_version_0_2_1_starts_the_passes_again() {
        let dir = tempfile::tempdir().unwrap();
        let text = include_str!("../tests/fixtures/state-0.2.1/passes.json");
        fs::write(dir.path().join(PASSES), text).unwrap();
        let old: serde_json::Value = serde_json::from_str(text).unwrap();
        assert!(old["chats"].is_string() && old["scan_done"] == true);
        let keys: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/state-0.2.1/keys.json"
        ))
        .unwrap();
        let rk = inkluse_client::read_key::ReadKey::from_text(keys["read_key"].as_str().unwrap())
            .unwrap();
        let tables: Vec<u32> = serde_json::from_value(old["tables"].clone()).unwrap();
        let read = Passes::load(
            dir.path(),
            old["tag"].as_str().unwrap(),
            tables,
            false,
            &rk.keys[0],
        )
        .unwrap();
        assert!(!read.scan_done && read.scan.chats.is_empty());
    }
}
