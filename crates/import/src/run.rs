//! The phases of one run (see the crate documentation) and how it closes.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::Path;
use std::rc::Rc;
use std::time::Instant;

use inkluse_client::cancel::Cancel;
use inkluse_client::read_key::ReadKey;
use inkluse_client::reader::{
    Consumer, ConsumerError, Finding, Reader, VerifiedEntry, VerifiedRedaction,
};
use inkluse_client::store::Store;
use inkluse_client::writer::{DeviceWriter, WriterConfig};
use inkluse_core::keys::{DeviceId, ReaderKey};
use inkluse_core::proto::{self, ImportResult, RawKind};
use inkluse_core::record::Position;
use inkluse_core::sig::Signer;
use inkluse_core::text::hex_encode;
use inkluse_core::writer::RunEnd;
use inkluse_model::project::{Projection, Ref, project};
use inkluse_model::{SnapshotBuilder, descriptor, observation, stable, walker, wire};
use inkluse_replica::sync::Feed;
use inkluse_replica::{Recognition, Replica, SnapshotSeen};
use inkluse_signal_backup::{
    BackupKey, Entry, Folder, Opened, Part, Readiness, Snapshot, Source, SourceFile,
};
use prost::Message;

use crate::diagnostic::Diagnostic;
use crate::media::{Pointer, Pointers, Reopen, Stopped};
use crate::state::{Passes, State, Tripped};
use crate::{
    AccessWithdrawn, ArchiveFull, Breaker, Config, Error, FirstLook, ImportOptions, Keys, Listener,
    Mode, OpenStore, Phase, Progress, Reason, RunOutcome, RunReport, RunResult, StoreRequest,
    Tables,
};

/// What a run is given besides its keys, source, store and local store.
pub(crate) struct Context<'a> {
    pub dir: &'a Path,
    pub config: &'a Config,
    pub software: &'a str,
    pub tables: Tables,
    pub clock: &'a (dyn Fn() -> Instant + Send + Sync),
    pub cancel: &'a Cancel,
    /// The cancel came from the system ending the run's time.
    pub expired: &'a std::sync::atomic::AtomicBool,
    pub listener: &'a dyn Listener,
}

/// Why a run stopped before its phases were through.
#[derive(Debug)]
enum Halt {
    Cancelled,
    Budget,
    /// Nothing to import yet.
    Wait(Reason),
    Fail(Reason),
    /// The state directory or the local store failed.
    Local(String),
    /// The device secret does not hold together.
    Key(String),
    /// The vault has no room: its code.
    Full(String),
}

type Step<T = ()> = Result<T, Halt>;

/// A source borrowed, so that the folder and the diagnostic both read it.
/// It notes an answer of [`AccessWithdrawn`], which the reader reduces to
/// its kind.
struct ByRef<'a, S>(&'a S, Rc<Cell<bool>>);

impl<S: Source> ByRef<'_, S> {
    fn noted<T>(&self, r: io::Result<T>) -> io::Result<T> {
        if let Err(e) = &r
            && AccessWithdrawn::is(e)
        {
            self.1.set(true);
        }
        r
    }
}

impl<S: Source> Source for ByRef<'_, S> {
    fn list(&self, dir: &str) -> io::Result<Vec<Entry>> {
        self.noted(self.0.list(dir))
    }

    fn open(&self, path: &str) -> io::Result<Box<dyn SourceFile>> {
        self.noted(self.0.open(path))
    }
}

/// The snapshot a run reads.
struct Picked {
    name: String,
    tag: [u8; 32],
    backup_time_ms: i64,
    complete: bool,
    backup_id: [u8; 16],
}

/// An unfinished upload's blob id and next chunk.
type BlobAt = ([u8; 16], u32);

/// What this run read, wrote and counted besides the scan's counts, which
/// belong to the snapshot ([`Passes::scan`]).
#[derive(Default)]
struct Counts {
    snapshot: Option<Picked>,
    signal_version: Option<String>,
    frames: u64,
    written: u64,
    changed_written: u64,
    /// Messages this run wrote: new ones, and known ones with a new
    /// observation.
    messages_new: u64,
    messages_changed: u64,
    media_referenced: u64,
    media_uploaded: u64,
    bytes_sent: u64,
    not_on_phone: u64,
    waiting_for_signal: u64,
    waiting_for_signal_bytes: u64,
    waiting_bytes: u64,
    missing: u64,
    damaged: u64,
    /// Files the vault refused for a reason of its own.
    refused_files: u64,
    metered: bool,
    /// Where the scan and the text pass stood, and the unfinished upload,
    /// when this run took over the snapshot's passes.
    took_over: Option<(u64, u64, Option<BlobAt>)>,
    kinds: BTreeMap<String, u64>,
    /// The breaker tripped and the run writes its sample only.
    breaker: Option<Breaker>,
    /// Changed observations a tripped breaker lets through.
    sample_limit: u64,
    past_breaker: bool,
    text_through: bool,
    media_through: bool,
    idle: bool,
    /// Reading the picked snapshot's `main` failed: nothing remembered of
    /// its passes may be relied on.
    read_failed: bool,
    /// The learn phase gave the index more than this device's own writes
    /// (another device's records, a redaction, a retraction): what earlier
    /// runs counted against the index no longer holds.
    learned_elsewhere: bool,
    first_look: Option<FirstLook>,
    /// Signal is writing a snapshot newer than the one this run read.
    signal_writing: bool,
    /// A check could not reach the vault and read what the index knew.
    vault_unreachable: bool,
    /// The vault had no room, as it said.
    full: Option<ArchiveFull>,
    step: &'static str,
    rule: Option<String>,
}

struct Run<'a, 's, S> {
    cx: &'a Context<'a>,
    mode: Mode,
    opts: ImportOptions,
    started_ms: i64,
    deadline: Option<Instant>,
    replica: &'a mut Replica,
    store: &'s dyn Store,
    writer: Option<DeviceWriter<'s>>,
    signer: Signer,
    device: DeviceId,
    /// The reader the index learns through, from the learn phase on.
    reader: Option<Reader>,
    read_key: ReadKey,
    /// The newest generation's key, which seals what `passes.json` says per
    /// chat.
    chats_key: ReaderKey,
    backup_key: BackupKey,
    source: &'a S,
    /// The source answered that the permission to read it was withdrawn.
    withdrawn: Rc<Cell<bool>>,
    state: State,
    /// The passes over the picked snapshot: those earlier runs left for an
    /// import, fresh ones for a check.
    p: Passes,
    c: Counts,
    /// When the run last noted how far it got ([`Run::note`]).
    noted: Option<Instant>,
}

pub(crate) fn run<S: Source>(
    cx: &Context<'_>,
    replica: &mut Replica,
    keys: &Keys<'_>,
    source: S,
    open_store: &OpenStore<'_>,
    mode: Mode,
) -> Result<RunOutcome, Error> {
    let started = (cx.clock)();
    let started_ms = inkluse_client::now_ms();
    let read_key =
        ReadKey::from_text(keys.read_key).map_err(|e| Error::InvalidKey(e.to_string()))?;
    let signer = Signer::from_secret_bytes(keys.device_secret)
        .map_err(|e| Error::InvalidKey(format!("device secret: {e}")))?;
    let device = signer.key_set().device_id();
    let backup_key = BackupKey::from_bytes(
        keys.signal_backup_key
            .try_into()
            .map_err(|_| Error::InvalidKey("Signal's backup key is not 32 bytes".into()))?,
    );
    let opts = match mode {
        Mode::Check => ImportOptions::default(),
        Mode::Import(o) => o,
    };
    let deadline = opts
        .budget
        .map(|b| started + b.saturating_sub(cx.config.seal_reserve()));
    let store = open_store(StoreRequest {
        cancel: cx.cancel,
        io_timeouts: deadline.map(|d| cx.config.budget_io(d)),
    })
    .map_err(Error::Store)?;
    if *store.owner_anchor() != read_key.owner_anchor {
        return Err(Error::InvalidKey(
            "the read key is of another archive than the store holds".into(),
        ));
    }
    let chats_key = read_key
        .keys
        .iter()
        .max_by_key(|k| k.generation())
        .cloned()
        .ok_or_else(|| Error::InvalidKey("the read key holds no generation key".into()))?;
    let (mut state, rebuild) = match mode {
        Mode::Check => (State::load(cx.dir)?, false),
        Mode::Import(_) => State::load_to_write(cx.dir)?,
    };
    state.first_run_ms.get_or_insert(started_ms);

    let writer = match mode {
        Mode::Check => None,
        Mode::Import(_) => {
            let dir = cx.dir.join("writer");
            if !dir.exists() {
                DeviceWriter::init(&dir).map_err(storage)?;
            }
            let mut w = DeviceWriter::open(
                &dir,
                &*store,
                &signer,
                read_key.keys.clone(),
                WriterConfig {
                    software: cx.software.to_owned(),
                    batch_bytes: cx.config.batch_bytes,
                    seal_every_ms: cx.config.seal_every(),
                },
            )
            .map_err(storage)?;
            // The index learns this device's records from the batches the
            // vault acknowledged: the outbox keeps them until it has.
            w.keep_until_learned().map_err(storage)?;
            w.set_cancel(cx.cancel);
            Some(w)
        }
    };
    if rebuild {
        // What a run-state file that did not parse held of the clocks is in
        // the writer and the index as well.
        state.phone_clock_ms = writer.as_ref().and_then(|w| w.status().newest_seal_wall_ms);
        state.source_clock_ms = replica
            .snapshots()
            .map_err(|e| Error::Storage(e.to_string()))?
            .iter()
            .filter(|s| s.text_archived)
            .map(|s| s.backup_time_ms)
            .max();
    }
    let mut r = Run {
        cx,
        mode,
        opts,
        started_ms,
        deadline,
        replica,
        store: &*store,
        writer,
        signer,
        device,
        reader: None,
        read_key,
        chats_key,
        backup_key,
        source: &source,
        withdrawn: Rc::default(),
        state,
        p: Passes::default(),
        c: Counts::default(),
        noted: None,
    };
    r.note(None)?;
    let end = r.phases();
    r.close(end)
}

impl<S: Source> Run<'_, '_, S> {
    fn progress(&self, phase: Phase, done: u64, total: u64, bytes_total: u64) {
        self.cx.listener.progress(Progress {
            phase,
            done,
            total,
            bytes_sent: self.c.bytes_sent,
            bytes_total,
        });
    }

    /// A phase starts: `done` of its `total` steps are what earlier runs
    /// did.
    fn begin(&mut self, phase: Phase, step: &'static str, done: u64, total: u64) {
        self.c.step = step;
        self.progress(phase, done, total, 0);
    }

    /// Cancel and budget, checked between frames and between files.
    fn check(&self) -> Step {
        if self.cx.cancel.is_cancelled() {
            return Err(Halt::Cancelled);
        }
        if self.deadline.is_some_and(|d| (self.cx.clock)() >= d) {
            return Err(Halt::Budget);
        }
        Ok(())
    }

    fn local(e: inkluse_replica::Error) -> Halt {
        Halt::Local(e.to_string())
    }

    /// What a vault or writer error means for the run.
    fn vault(&self, e: inkluse_client::Error) -> Halt {
        use inkluse_client::Error as E;
        if self.cx.cancel.is_cancelled() {
            return Halt::Cancelled;
        }
        match e {
            E::Cancelled => Halt::Cancelled,
            E::NotSignedIn(_) => Halt::Fail(Reason::SignedOut),
            E::Transport(_) => Halt::Fail(Reason::VaultUnreachable),
            E::NoKeyForGeneration { .. } => Halt::Fail(Reason::RotatedElsewhere),
            E::WriterStopped(m) if m.contains("revoked") => Halt::Fail(Reason::Revoked),
            E::Io { source, .. } => Halt::Local(source.kind().to_string()),
            E::Consumer(e) => Halt::Local(e.to_string()),
            E::Vault { code, .. } if code == "quota_exceeded" || code == "storage_full" => {
                Halt::Full(code)
            }
            // The writer refuses to seal with a device secret that does not
            // hold together.
            E::Format(_) if self.signer.check().is_err() => {
                Halt::Key("its hash-based keys do not match their public halves".into())
            }
            _ => Halt::Fail(Reason::VaultRefused),
        }
    }

    /// What a failure to read Signal's folder means for the run; the rule
    /// goes into the diagnostic.
    fn read(&mut self, e: inkluse_signal_backup::Error) -> Halt {
        use inkluse_signal_backup::Error as E;
        if self.rule_is_unset() {
            self.c.rule = Some(e.to_string());
        }
        self.c.read_failed = true;
        match e {
            E::Changed(_) | E::Missing(Part::Main | Part::Metadata) | E::NoSnapshot => {
                Halt::Fail(Reason::SourceChanged)
            }
            E::NoBackupFolder => Halt::Wait(Reason::NoBackup),
            E::Io(..) if self.withdrawn.get() => Halt::Fail(Reason::FolderAccessLost),
            E::Io(_, io::ErrorKind::PermissionDenied) => Halt::Fail(Reason::CannotReadWhileLocked),
            E::Io(Part::Folder, _) => Halt::Fail(Reason::CannotReadFolder),
            E::Mac(Part::Main) => Halt::Fail(Reason::WrongSignalKey),
            _ => Halt::Fail(Reason::UnreadableBackup),
        }
    }

    fn rule_is_unset(&self) -> bool {
        self.c.rule.is_none()
    }

    /// Makes the device's hash-based signing keys on another thread while
    /// the run reads, so that its first seal does not wait for them.
    fn prepare_signer(&self) {
        if self.writer.is_some() {
            let s = self.signer.clone();
            // Without the thread, the first seal makes them.
            let _ = std::thread::Builder::new()
                .name("inkluse-device-keys".into())
                .spawn(move || s.check());
        }
    }

    /// Before anything the run writes may need a seal: a device secret that
    /// does not hold together ends the run here.
    fn ready_to_sign(&self) -> Step {
        self.signer.check().map_err(|e| Halt::Key(e.to_string()))
    }

    fn phases(&mut self) -> Step {
        self.check()?;
        if let Some(w) = self.writer.as_mut() {
            self.c.step = "resume";
            self.cx.listener.progress(Progress {
                phase: Phase::Resume,
                done: 0,
                total: 0,
                bytes_sent: 0,
                bytes_total: 0,
            });
            // Sends what an interrupted run left and opens this run's epoch:
            // its first checkpoint is a seal when entries stand unsealed.
            let started = w.upload().and_then(|()| w.start(inkluse_client::now_ms()));
            started.map_err(|e| self.vault(e))?;
        }
        self.check()?;

        self.begin(Phase::Learn, "learn", 0, 0);
        self.learn()?;
        self.check()?;

        self.begin(Phase::Pick, "pick", 0, 0);
        let source = ByRef(self.source, self.withdrawn.clone());
        let folder = Folder::locate(source, self.cx.config.limits()).map_err(|e| self.read(e))?;
        let picked = self.pick(&folder)?;
        let seen = self
            .replica
            .snapshots()
            .map_err(Self::local)?
            .into_iter()
            .find(|s| s.tag == picked.tag);
        // A snapshot known by its tag skips the full read; if it then does
        // not read, authenticating it in full says why (a wrong key fails
        // its MAC).
        let opened = folder
            .open_known(&picked.name, &self.backup_key, Some(&picked.tag))
            .or_else(|_| folder.open(&picked.name, &self.backup_key));
        let mut snap = match opened.map_err(|e| self.read(e))? {
            Opened::Ready(s) => s,
            Opened::NotReady => return Err(Halt::Wait(Reason::SignalStillWriting)),
        };
        let complete = snap.readiness() == Readiness::Complete;
        let backup_id = *snap.backup_id();
        // A snapshot known by its tag was not authenticated in this run:
        // its time is the one remembered from when it was.
        let backup_time_ms = match &seen {
            Some(s) => s.backup_time_ms,
            None => i64::try_from(snap.backup_time_ms()).unwrap_or(i64::MAX),
        };
        self.c.signal_version = inkluse_model::app_version(snap.backup_info()).ok();
        self.c.snapshot = Some(Picked {
            complete,
            backup_id,
            backup_time_ms,
            ..picked
        });
        let tag = self.c.snapshot.as_ref().expect("set").tag;
        let tag_hex = hex_encode(&tag);
        let text_archived = seen.as_ref().is_some_and(|s| s.text_archived);

        if self.mode == Mode::Check && !complete {
            return Err(Halt::Wait(Reason::SignalStillWriting));
        }
        if self.mode != Mode::Check {
            if text_archived
                && complete
                && self.state.media_done.as_deref() == Some(tag_hex.as_str())
            {
                // Nothing new: the run closes with an idle checkpoint.
                self.c.idle = true;
                self.c.text_through = true;
                self.c.media_through = true;
                return Ok(());
            }
            self.prepare_signer();
            self.p = self.passes(&tag_hex)?;
            self.c.took_over = Some((self.p.scanned, self.p.texted, self.blob_progress()));
        }
        if self.mode != Mode::Check && text_archived {
            // The text is archived; media is waiting, or the manifest has
            // appeared since.
            self.c.text_through = true;
            self.begin(Phase::Scan, "scan", 0, 0);
            let pointers = self.file_pass(&mut snap)?;
            return self.media(&folder, pointers, complete);
        }

        // Format version of the file itself.
        if backup_info_version(snap.backup_info()) != Some(1) {
            self.c.rule = Some("BackupInfo.version is not 1".into());
            return Err(Halt::Fail(Reason::UnreadableBackup));
        }

        // The numbering, and the read that every later pass of this run
        // relies on: the whole of `main`, verified to its tag.
        self.begin(Phase::Authenticate, "authenticate", 0, 0);
        let mut builder = SnapshotBuilder::new();
        let mut kinds = BTreeMap::new();
        self.pass(&mut snap, |_, _, frame| {
            // A frame that does not read here fails again when observed,
            // and is counted there.
            if numbers_something(frame) {
                let _ = builder.add_frame(frame);
            }
            *kinds.entry(frame_kind(frame)).or_default() += 1;
            Ok(())
        })?;
        self.c.frames = kinds.values().sum();
        self.c.kinds = kinds;
        let mut lookup = None;
        let replica = &*self.replica;
        let numbering = builder.finish(&mut |c| match replica.known_recipient(c) {
            Ok(k) => k,
            Err(e) => {
                lookup.get_or_insert(e);
                None
            }
        });
        if let Some(e) = lookup {
            return Err(Self::local(e));
        }

        let mut pointers = Pointers::default();
        self.scan(&mut snap, &numbering, &mut pointers)?;
        self.refused()?;
        self.breaker(&tag_hex)?;
        if self.mode == Mode::Check {
            self.first_look(&pointers);
            return Ok(());
        }
        if self.c.breaker.is_some() && self.c.sample_limit == 0 {
            // The sample of this snapshot is in the archive already.
            return Err(Halt::Fail(Reason::Breaker));
        }

        self.ready_to_sign()?;
        let pointers = self.text(&mut snap, &numbering)?;
        if self.c.breaker.is_some() {
            return Err(Halt::Fail(Reason::Breaker));
        }
        self.c.text_through = true;
        self.media(&folder, pointers, complete)
    }

    /// Frames the reader refused leave the snapshot's text incomplete: a
    /// check says so with any of them, an import stops before writing above
    /// the configured share of the snapshot's frames.
    fn refused(&mut self) -> Step {
        let refused = self.p.scan.failed.values().sum::<u64>();
        let share = self.cx.config.refused_percent;
        if refused == 0 || (self.mode != Mode::Check && refused * 100 <= share * self.c.frames) {
            return Ok(());
        }
        if self.rule_is_unset() {
            self.c.rule = Some(format!(
                "{refused} of {} frames refused by the reader",
                self.c.frames
            ));
        }
        Err(Halt::Fail(Reason::UnreadableBackup))
    }

    /// The unfinished upload's id and next chunk.
    fn blob_progress(&self) -> Option<BlobAt> {
        let p = self.writer.as_ref()?.pending_blob()?;
        Some((p.id, p.next_chunk))
    }

    /// Whether this run got further than the runs before it: through frames
    /// of the passes, an observation or a file written, or a chunk stored.
    fn got_further(&self) -> bool {
        let Some((scanned, texted, blob)) = self.c.took_over else {
            return self.c.written > 0 || self.c.media_uploaded > 0;
        };
        self.p.scanned > scanned
            || self.p.texted > texted
            || self.c.written > 0
            || self.c.media_uploaded > 0
            || self.blob_progress().is_some_and(|b| Some(b) != blob)
    }

    /// What earlier runs left of the passes over the snapshot with `tag`,
    /// read as this run reads it.
    fn passes(&self, tag: &str) -> Step<Passes> {
        let t = self.cx.tables;
        let tables = std::iter::once(t.current.version)
            .chain(t.earlier.iter().map(|e| e.version))
            .collect();
        let kept = Passes::load(
            self.cx.dir,
            tag,
            tables,
            self.opts.skip_disappearing,
            &self.chats_key,
        )
        .map_err(|e| Halt::Local(e.to_string()))?;
        if self.c.learned_elsewhere {
            return Ok(Passes {
                tag: kept.tag,
                tables: kept.tables,
                skip_disappearing: kept.skip_disappearing,
                ..Passes::default()
            });
        }
        Ok(kept)
    }

    /// The index learns this device's own records from the batches the vault
    /// acknowledged, and everything else from the vault. The vault's head of
    /// this device's stream must be the newest record it acknowledged, and
    /// the index must hold the stream up to it; otherwise (a vault that
    /// keeps less than it acknowledged, a local store that was replaced) the
    /// index reads the stream back from the vault. Whether anything but this
    /// device's own writes reached the index is in `learned_elsewhere`.
    fn learn(&mut self) -> Step {
        let page = self.cx.config.sync_page_size;
        let thresholds = self.cx.config.thresholds();
        self.reader = Some(
            inkluse_replica::sync::reader(self.replica, &self.read_key, page)
                .map_err(|e| self.vault(e))?,
        );
        // Before learning from them: what the vault acknowledged must be
        // what it holds.
        let trusted = match &self.writer {
            Some(w) => w
                .store_holds_what_it_acknowledged()
                .map_err(|e| self.vault(e))?,
            None => true,
        };
        self.feed_own()?;
        let mut reader = self.reader.take().expect("set above");
        reader.leave_out(self.device);
        let own = hex_encode(&self.device);
        let mut watch = Watch {
            feed: Feed::new(&mut *self.replica),
            touched: false,
        };
        let synced = reader.sync(
            self.store,
            &mut watch,
            &thresholds,
            inkluse_client::now_ms(),
        );
        self.c.learned_elsewhere = watch.touched;
        let missing = match synced {
            Ok(report) => report.findings.iter().any(|f| match f {
                Finding::HeadMismatch { device, .. } | Finding::Waiting { device, .. } => {
                    *device == own
                }
                _ => false,
            }),
            // A check reads what the index already knows when the vault
            // cannot be reached.
            Err(inkluse_client::Error::Transport(_)) if self.mode == Mode::Check => {
                self.c.vault_unreachable = true;
                false
            }
            Err(e) => return Err(self.vault(e)),
        };
        if missing || !trusted {
            let mut again = inkluse_replica::sync::reader(self.replica, &self.read_key, page)
                .map_err(|e| self.vault(e))?;
            again.reset_cursor();
            let mut watch = Watch {
                feed: Feed::new(&mut *self.replica),
                touched: false,
            };
            let synced = again.sync(
                self.store,
                &mut watch,
                &thresholds,
                inkluse_client::now_ms(),
            );
            self.c.learned_elsewhere |= watch.touched;
            synced.map_err(|e| self.vault(e))?;
            reader = again;
        }
        self.reader = Some(reader);
        Ok(())
    }

    /// Hands the index what the vault acknowledged of this device's writes
    /// since it last learned, verified as the reader verifies what it
    /// downloads.
    fn feed_own(&mut self) -> Step {
        let fed = match (self.writer.as_mut(), self.reader.as_mut()) {
            (Some(w), Some(reader)) if !w.unlearned().is_empty() => {
                let n = w.unlearned().len();
                reader
                    .apply_own(
                        self.store,
                        &mut Feed::new(&mut *self.replica),
                        &self.device,
                        w.unlearned(),
                    )
                    .and_then(|()| w.learned(n))
            }
            _ => return Ok(()),
        };
        fed.map_err(|e| self.vault(e))
    }

    /// The newest readable snapshot by its authenticated backup time. A
    /// snapshot known by its tag is not authenticated again.
    fn pick(&mut self, folder: &Folder<ByRef<'_, S>>) -> Step<Picked> {
        let entries = folder.snapshots().map_err(|e| self.read(e))?;
        let seen: Vec<SnapshotSeen> = self.replica.snapshots().map_err(Self::local)?;
        // A backup time ahead of this phone's clock by more than the skew is
        // a phone clock that was wrong when Signal wrote it: ranked, it
        // would stay the newest for good.
        let latest = inkluse_client::now_ms().saturating_add(self.cx.config.thresholds().skew_ms);
        let (mut best, mut not_ready, mut failure) = (None::<Picked>, false, None);
        // The newest name of a snapshot Signal is still writing.
        let mut writing = folder.being_written().map_err(|e| self.read(e))?;
        for e in entries {
            self.check()?;
            let tag = match folder.main_tag(&e.name) {
                Ok(t) => t,
                Err(_) if !e.has_manifest => {
                    not_ready = true;
                    writing = writing.max(Some(e.named_at_ms));
                    continue;
                }
                Err(err) => {
                    failure.get_or_insert(err);
                    continue;
                }
            };
            let time = match seen.iter().find(|s| s.tag == tag) {
                Some(s) => s.backup_time_ms,
                None => match folder.open(&e.name, &self.backup_key) {
                    Ok(Opened::Ready(s)) => {
                        let time = i64::try_from(s.backup_time_ms()).unwrap_or(i64::MAX);
                        self.replica
                            .remember_snapshot(&SnapshotSeen {
                                tag,
                                name: e.name.clone(),
                                backup_time_ms: time,
                                text_archived: false,
                                complete: s.readiness() == Readiness::Complete,
                            })
                            .map_err(Self::local)?;
                        time
                    }
                    Ok(Opened::NotReady) => {
                        not_ready = true;
                        writing = writing.max(Some(e.named_at_ms));
                        continue;
                    }
                    Err(err) => {
                        failure.get_or_insert(err);
                        continue;
                    }
                },
            };
            if time > latest {
                continue;
            }
            if best.as_ref().is_none_or(|b| time > b.backup_time_ms) {
                best = Some(Picked {
                    name: e.name,
                    tag,
                    backup_time_ms: time,
                    complete: e.has_manifest,
                    backup_id: [0; 16],
                });
            }
        }
        // A newer snapshot than the one read is on its way: the run says so.
        self.c.signal_writing = writing.is_some_and(|w| {
            best.as_ref()
                .is_none_or(|b| inkluse_signal_backup::snapshot_time_ms(&b.name) < Some(w))
        });
        match (best, failure) {
            (Some(b), _) => Ok(b),
            (None, Some(err)) => Err(self.read(err)),
            (None, None) if not_ready || self.c.signal_writing => {
                Err(Halt::Wait(Reason::SignalStillWriting))
            }
            (None, None) => Err(Halt::Wait(Reason::NoBackup)),
        }
    }

    /// One pass over the snapshot's frames, each handed to `f` with its
    /// number. A pass counts only once its last frame verified.
    fn pass(
        &mut self,
        snap: &mut Snapshot<'_, ByRef<'_, S>>,
        mut f: impl FnMut(&mut Self, u64, &[u8]) -> Step,
    ) -> Step {
        let frames = snap.frames().map_err(|e| self.read(e))?;
        for (i, frame) in (0u64..).zip(frames) {
            self.check()?;
            let frame = frame.map_err(|e| self.read(e))?;
            f(self, i, &frame)?;
            self.note_in_time(|| None)?;
        }
        Ok(())
    }

    /// The scan: counts what the index does not know, from the frame where
    /// an earlier run's scan of this snapshot stopped, and lists the frames
    /// that name a file. `pointers` gets the files of the frames this run
    /// scans.
    fn scan(
        &mut self,
        snap: &mut Snapshot<'_, ByRef<'_, S>>,
        numbering: &inkluse_model::Snapshot,
        pointers: &mut Pointers,
    ) -> Step {
        let (from, total) = (self.p.scanned, self.c.frames);
        self.begin(Phase::Scan, "scan", from, total);
        if self.p.scan_done {
            return Ok(());
        }
        let mut seen = HashSet::new();
        if from == 0 {
            let info = snap.backup_info().to_vec();
            self.frame(RawKind::BackupInfo, &info, numbering, &mut seen, false)?;
        }
        self.pass(snap, |r, i, frame| {
            if i < from {
                return Ok(());
            }
            let kept = r.frame(RawKind::BackupFrame, frame, numbering, &mut seen, false)?;
            if kept && pointers.add_frame(frame) {
                r.p.file_frames.push(i);
            }
            r.p.scanned = i + 1;
            if r.p.scanned % 1000 == 0 {
                r.progress(Phase::Scan, r.p.scanned, total, 0);
            }
            Ok(())
        })?;
        self.p.scan_done = true;
        self.p.listed = true;
        Ok(())
    }

    /// The text pass: seals what the index does not know, from the frame
    /// where an earlier run's text pass over this snapshot stopped; a
    /// tripped breaker's sample from the first frame. Returns the files the
    /// snapshot names, read from the frames the scan listed.
    fn text(
        &mut self,
        snap: &mut Snapshot<'_, ByRef<'_, S>>,
        numbering: &inkluse_model::Snapshot,
    ) -> Step<Pointers> {
        let sample = self.c.breaker.is_some();
        let from = if sample { 0 } else { self.p.texted };
        let total = self.c.frames;
        self.begin(Phase::Text, "text", from, total);
        self.note_now(None)?;
        // A copy: the record stays whole for what the pass notes.
        let files = self.p.file_frames.clone();
        let mut pointers = Pointers::default();
        let mut seen = HashSet::new();
        let mut walked = Ok(());
        if from == 0 {
            let info = snap.backup_info().to_vec();
            walked = self
                .frame(RawKind::BackupInfo, &info, numbering, &mut seen, true)
                .map(drop);
        }
        if walked.is_ok() {
            walked = self.pass(snap, |r, i, frame| {
                if files.binary_search(&i).is_ok() {
                    pointers.add_frame(frame);
                }
                if i < from {
                    return Ok(());
                }
                r.frame(RawKind::BackupFrame, frame, numbering, &mut seen, true)?;
                if !sample {
                    r.p.texted = i + 1;
                }
                if (i + 1) % 1000 == 0 {
                    r.progress(Phase::Text, i + 1, total, 0);
                }
                Ok(())
            });
        }
        walked.map(|()| pointers)
    }

    /// A pass that only reads the files the snapshot names: from the frames
    /// listed for it, or from every frame when none are.
    fn file_pass(&mut self, snap: &mut Snapshot<'_, ByRef<'_, S>>) -> Step<Pointers> {
        let listed = self.p.listed;
        // A copy: the record stays whole for what the pass notes.
        let files = self.p.file_frames.clone();
        let mut pointers = Pointers::default();
        let mut found = Vec::new();
        let passed = self.pass(snap, |_, i, frame| {
            if !listed {
                if pointers.add_frame(frame) {
                    found.push(i);
                }
            } else if files.binary_search(&i).is_ok() {
                pointers.add_frame(frame);
            }
            Ok(())
        });
        if !listed {
            self.p.file_frames = found;
        }
        passed?;
        self.p.listed = true;
        Ok(pointers)
    }

    /// Observes one frame and, with `write`, writes it unless the index
    /// knows it. Whether it stays in: `false` for a message a redaction or
    /// the policy on disappearing messages leaves out, whose files are left
    /// out with it.
    fn frame(
        &mut self,
        kind: RawKind,
        bytes: &[u8],
        numbering: &inkluse_model::Snapshot,
        seen: &mut HashSet<[u8; 16]>,
        write: bool,
    ) -> Step<bool> {
        let tables = self.cx.tables;
        let count = !write;
        let observed = match walker::observe_with(tables.current, kind, bytes, numbering) {
            Ok(o) => o,
            Err(e) => {
                if count {
                    *self.p.scan.failed.entry(rule(&e)).or_default() += 1;
                }
                return Ok(true);
            }
        };
        if count {
            for p in &observed.stripped {
                if p.rsplit('.')
                    .next()
                    .is_some_and(|n| n.parse::<u32>().is_ok())
                {
                    *self.p.scan.unknown.entry(p.clone()).or_default() += 1;
                }
            }
        }
        let earlier =
            walker::earlier_identities(tables.earlier, kind, bytes, numbering, &observed.raw)
                .unwrap_or_default();
        let picked = self.c.snapshot.as_ref().expect("picked before the passes");
        let mut obs = observation(
            kind,
            observed,
            picked.backup_id,
            picked.backup_time_ms,
            &picked.name,
        );
        obs.canonical_table = tables.current.version;
        let message = match project(&obs) {
            Ok(Projection::Message(m)) => Some(m),
            Ok(_) => None,
            // What the types cannot decode is refused as the walker's
            // refusals are: the archive would hold it as something else.
            Err(e) => {
                if count {
                    *self.p.scan.failed.entry(rule(&e)).or_default() += 1;
                }
                return Ok(true);
            }
        };
        if let Some(m) = &message {
            let chat = m.chat.key();
            let timed = m.expires_in_ms.is_some_and(|t| t > 0);
            if count {
                let s = &mut self.p.scan;
                let sent = i64::try_from(m.sent_ms).unwrap_or(i64::MAX);
                s.messages += 1;
                let line = s.chats.entry(chat.clone()).or_default();
                line.messages += 1;
                line.first_sent_ms = Some(line.first_sent_ms.map_or(sent, |f| f.min(sent)));
                line.last_sent_ms = Some(line.last_sent_ms.map_or(sent, |l| l.max(sent)));
                if timed {
                    line.timed += 1;
                    s.disappearing_messages += 1;
                    s.disappearing_chats.insert(chat.clone());
                }
            }
            if timed && self.opts.skip_disappearing {
                if count {
                    let s = &mut self.p.scan;
                    s.chats.entry(chat).or_default().skipped_by_policy += 1;
                    skip(
                        s,
                        "message",
                        "a disappearing-message timer; skipped by choice",
                    );
                }
                return Ok(false);
            }
            if let (Ref::Stable(c), Ref::Stable(a)) = (&m.chat, &m.author) {
                let sent = i64::try_from(m.sent_ms).unwrap_or(i64::MAX);
                if self
                    .replica
                    .suppresses_message(c, a, sent)
                    .map_err(Self::local)?
                {
                    if count {
                        skip(&mut self.p.scan, "message", "a redaction names it");
                    }
                    return Ok(false);
                }
            }
        }
        let identity: [u8; 64] = obs.identity[..].try_into().expect("64 bytes");
        if !seen.insert(identity[..16].try_into().expect("16 bytes")) {
            // The same observation twice in one snapshot is written once.
            return Ok(true);
        }
        let key = message.as_ref().map(|m| m.key());
        let recognised = self
            .replica
            .recognise(&identity, &earlier, key.as_ref())
            .map_err(Self::local)?;
        let changed = match recognised {
            Recognition::Known => {
                self.p.scan.known += u64::from(count);
                return Ok(true);
            }
            Recognition::KnownUnderEarlierTable { archived } => {
                self.p.scan.known += u64::from(count);
                if write {
                    self.replica
                        .note_identity(&identity, &archived)
                        .map_err(Self::local)?;
                }
                return Ok(true);
            }
            Recognition::Changed => true,
            Recognition::New => false,
        };
        // Known under an earlier table that removed a field this one names:
        // the frame is written again with the field, and Signal changed
        // nothing.
        let renamed = !tables.earlier.is_empty() && {
            let ids = walker::earlier_identities_of_other_bytes(
                tables.earlier,
                kind,
                bytes,
                numbering,
                &obs.raw,
            )
            .unwrap_or_default();
            let mut known = false;
            for id in &ids {
                known |= self.replica.knows_identity(id).map_err(Self::local)?;
            }
            known
        };
        let changed = changed && !renamed;
        if count {
            let s = &mut self.p.scan;
            match (renamed, changed, key.is_some()) {
                (true, _, _) => s.renamed += 1,
                (_, true, _) => s.messages_changed += 1,
                (_, false, true) => s.messages_new += 1,
                (_, false, false) => s.other_new += 1,
            }
            return Ok(true);
        }
        // A tripped breaker lets through its sample of changed observations
        // and nothing else.
        let sample = self.c.breaker.is_some();
        if sample && (!changed || self.c.changed_written >= self.c.sample_limit) {
            return Ok(true);
        }
        let entry = proto::Entry {
            kind: Some(proto::entry::Kind::Observation(obs)),
        }
        .encode_to_vec();
        let w = self.writer.as_mut().expect("the text pass writes");
        let appended = w.append(&entry, inkluse_client::now_ms());
        appended.map_err(|e| self.vault(e))?;
        self.c.written += 1;
        self.c.changed_written += u64::from(changed);
        if key.is_some() && !renamed {
            if changed {
                self.c.messages_changed += 1;
            } else {
                self.c.messages_new += 1;
            }
        }
        if !sample {
            self.p.written += 1;
        }
        self.feed_own().map(|()| true)
    }

    /// The breaker (changed known messages over known messages), unless
    /// a run goes or went past it for the snapshot it tripped on.
    fn breaker(&mut self, tag_hex: &str) -> Step {
        let known = self.replica.known_messages().map_err(Self::local)?;
        let changed = self.p.scan.messages_changed;
        let trips = known > 0 && changed * 100 > self.cx.config.breaker_percent * known;
        let standing = self
            .state
            .breaker
            .as_ref()
            .is_some_and(|b| b.tag == tag_hex);
        if trips && (self.p.past_breaker || (self.opts.past_breaker && standing)) {
            self.c.past_breaker = true;
            self.p.past_breaker = true;
            return Ok(());
        }
        if trips {
            let numbers = Breaker { known, changed };
            self.c.breaker = Some(numbers);
            // The sample of a snapshot is uploaded once.
            self.c.sample_limit = if standing {
                0
            } else {
                self.cx.config.breaker_sample
            };
            if self.mode != Mode::Check {
                self.state.breaker = Some(Tripped {
                    tag: tag_hex.to_owned(),
                    numbers,
                });
            }
        }
        Ok(())
    }

    fn first_look(&mut self, pointers: &Pointers) {
        let s = &self.p.scan;
        let (never, never_bytes) = pointers.never_downloaded();
        let mut look = FirstLook {
            messages: s.messages,
            chats: s.chats.values().filter(|c| c.messages > 0).count() as u64,
            first_message_at_ms: s.chats.values().filter_map(|c| c.first_sent_ms).min(),
            last_message_at_ms: s.chats.values().filter_map(|c| c.last_sent_ms).max(),
            attachments: pointers.len() as u64 + never,
            attachment_bytes: never_bytes,
            attachments_not_on_phone: never,
            disappearing_chats: s.disappearing_chats.len() as u64,
            disappearing_messages: s.disappearing_messages,
            signal_backup_bytes: folder_bytes(self.source),
            archive_room: None,
        };
        for p in pointers.iter() {
            look.attachment_bytes += p.size;
            look.attachments_not_on_phone += u64::from(p.keys.is_empty());
        }
        if !self.c.vault_unreachable {
            look.archive_room = self.store.tenant_summary().ok().and_then(|s| s.quota);
        }
        self.c.first_look = Some(look);
    }

    /// Every attachment on the phone that the index does not hold, newest
    /// message first.
    fn media(&mut self, folder: &Folder<ByRef<'_, S>>, pointers: Pointers, complete: bool) -> Step {
        let pending = self
            .writer
            .as_ref()
            .and_then(|w| w.pending_blob())
            .map(|p| p.source_hash);
        let (never, _) = pointers.never_downloaded();
        self.c.media_referenced += never;
        self.c.not_on_phone += never;
        let mut todo = Vec::new();
        for p in pointers.in_order(pending.as_deref()) {
            self.c.media_referenced += 1;
            if self
                .replica
                .knows_file(&p.plaintext_hash)
                .map_err(Self::local)?
            {
                continue;
            }
            if p.keys.is_empty() {
                self.c.not_on_phone += 1;
                continue;
            }
            todo.push(p);
        }
        let bytes_total: u64 = todo.iter().map(|p| p.size).sum();
        self.c.step = "media";
        // Noted before the listener hears of the phase: a process that ends
        // from here on leaves the text as archived and the media still to go.
        self.note_now(Some(bytes_total))?;
        self.progress(Phase::Media, 0, todo.len() as u64, bytes_total);
        if !self.opts.metered_ok && !todo.is_empty() {
            self.c.metered = true;
            self.c.waiting_bytes += bytes_total;
            return Ok(());
        }
        if !todo.is_empty() {
            self.ready_to_sign()?;
        }
        let mut waiting = false;
        for (i, p) in todo.iter().enumerate() {
            if let Err(h) = self.check() {
                self.c.waiting_bytes += todo[i..].iter().map(|p| p.size).sum::<u64>();
                return Err(h);
            }
            match self.upload(folder, p, complete) {
                Ok(true) => {}
                Ok(false) => waiting |= !complete,
                Err(h) => {
                    self.c.waiting_bytes += todo[i..].iter().map(|p| p.size).sum::<u64>();
                    return Err(h);
                }
            }
            self.progress(Phase::Media, i as u64 + 1, todo.len() as u64, bytes_total);
            self.note_in_time(|| Some(todo[i + 1..].iter().map(|p| p.size).sum()))?;
        }
        self.c.media_through = complete && !waiting && self.c.refused_files == 0;
        Ok(())
    }

    /// Uploads one file and writes the entry naming it. `false`: not
    /// archived, counted by its reason.
    fn upload(&mut self, folder: &Folder<ByRef<'_, S>>, p: &Pointer, complete: bool) -> Step<bool> {
        use inkluse_signal_backup::Error as E;
        let stopped = Rc::new(RefCell::new(None));
        let mut failure = None;
        for key in &p.keys {
            let mut file = Reopen {
                folder,
                hash: p.plaintext_hash,
                key: *key,
                size: p.size,
                deadline: self.deadline,
                clock: self.cx.clock,
                cancel: self.cx.cancel,
                stopped: stopped.clone(),
                file: None,
            };
            let w = self.writer.as_mut().expect("the media phase writes");
            let put = w.put_blob(&mut file, &p.plaintext_hash);
            let why = stopped.borrow_mut().take();
            match (put, why) {
                (Ok(blob), _) => {
                    let picked = self.c.snapshot.as_ref().expect("picked");
                    let entry = proto::Entry {
                        kind: Some(proto::entry::Kind::Media(proto::Media {
                            blob: Some(blob.to_proto()),
                            account_id: picked.backup_id.to_vec().into(),
                            signal_media_name: inkluse_model::signal_media_name(
                                &p.plaintext_hash,
                                &p.transit_key,
                            ),
                            mime_type: p.content_type.clone(),
                            file_name: p.file_name.clone(),
                            thumbnail: Default::default(),
                            observed_at_ms: picked.backup_time_ms,
                            signal_plaintext_hash: p.plaintext_hash.to_vec().into(),
                        })),
                    }
                    .encode_to_vec();
                    let w = self.writer.as_mut().expect("the media phase writes");
                    let appended = w.append(&entry, inkluse_client::now_ms());
                    appended.map_err(|e| self.vault(e))?;
                    self.c.media_uploaded += 1;
                    self.c.bytes_sent += p.size;
                    self.feed_own()?;
                    return Ok(true);
                }
                (Err(_), Some(Stopped::Budget)) => return Err(Halt::Budget),
                (Err(_), Some(Stopped::Cancelled)) => return Err(Halt::Cancelled),
                (Err(_), Some(Stopped::Source(e))) => failure = Some(e),
                // A file the vault refuses for a reason of its own waits for
                // the next run; the files after it go on.
                (Err(e), None) if refused_by_the_vault(&e) => {
                    self.c.refused_files += 1;
                    return Ok(false);
                }
                (Err(e), None) => return Err(self.vault(e)),
            }
        }
        match failure {
            Some(E::Io(..)) if self.withdrawn.get() => Err(Halt::Fail(Reason::FolderAccessLost)),
            Some(E::Io(_, io::ErrorKind::PermissionDenied)) => {
                Err(Halt::Fail(Reason::CannotReadWhileLocked))
            }
            Some(E::Missing(_)) if !self.snapshot_listed(folder) => {
                Err(Halt::Fail(Reason::SourceChanged))
            }
            _ if !complete => {
                self.c.waiting_for_signal += 1;
                self.c.waiting_for_signal_bytes += p.size;
                Ok(false)
            }
            Some(E::Missing(_)) => {
                self.c.missing += 1;
                Ok(false)
            }
            _ => {
                self.c.damaged += 1;
                Ok(false)
            }
        }
    }

    /// Whether the snapshot being read is still in the folder.
    fn snapshot_listed(&self, folder: &Folder<ByRef<'_, S>>) -> bool {
        let name = &self.c.snapshot.as_ref().expect("picked").name;
        folder
            .snapshots()
            .is_ok_and(|l| l.iter().any(|e| &e.name == name))
    }

    /// The result of the run, its report and the closing checkpoint.
    fn close(mut self, end: Step) -> Result<RunOutcome, Error> {
        self.progress(Phase::Close, 0, 0, 0);
        let (mut result, mut reason) = match &end {
            Ok(()) if self.c.breaker.is_some() && self.mode == Mode::Check => (RunResult::Ok, None),
            Ok(()) if self.c.refused_files > 0 => {
                (RunResult::OkMediaWaiting, Some(Reason::VaultRefused))
            }
            Ok(()) if self.c.waiting_for_signal > 0 => {
                (RunResult::OkMediaWaiting, Some(Reason::SignalStillWriting))
            }
            Ok(()) if self.c.metered => (RunResult::OkMediaWaiting, Some(Reason::MeteredNetwork)),
            Ok(()) => (RunResult::Ok, None),
            Err(Halt::Cancelled) => (RunResult::Unfinished, Some(Reason::Cancelled)),
            Err(Halt::Budget) => (RunResult::Unfinished, Some(Reason::BudgetSpent)),
            Err(Halt::Wait(r)) => (RunResult::Waiting, Some(*r)),
            Err(Halt::Fail(r)) => (RunResult::Failed, Some(*r)),
            Err(Halt::Full(code)) => {
                self.c.full = Some(self.full(code));
                (RunResult::Failed, Some(Reason::ArchiveFull))
            }
            Err(Halt::Local(e)) => return Err(Error::Storage(e.clone())),
            Err(Halt::Key(e)) => return Err(Error::InvalidKey(format!("device secret: {e}"))),
        };
        if result == RunResult::Ok && !self.p.scan.unknown.is_empty() {
            // Nothing is lost: the fields are in Signal's next backup too.
            reason = None;
        }
        if result == RunResult::Ok && reason.is_none() && self.frames_refused() > 0 {
            reason = Some(Reason::FramesLeftOut);
        }
        if result == RunResult::Ok && reason.is_none() && self.c.signal_writing {
            reason = Some(Reason::SignalStillWriting);
        }
        // A run the system ended, by its budget or by expiring its time,
        // before it got any further.
        let ended_by_system = match end {
            Err(Halt::Budget) => true,
            Err(Halt::Cancelled) => self.cx.expired.load(std::sync::atomic::Ordering::Relaxed),
            _ => false,
        };
        let stalled = ended_by_system && !self.got_further();
        if self.mode != Mode::Check {
            self.state.stalled_runs = if stalled {
                self.state.stalled_runs.saturating_add(1)
            } else {
                0
            };
            if self.state.stalled_runs >= self.cx.config.budget_stalls {
                reason = Some(Reason::BudgetTooShort);
            }
        }
        let finished_ms = inkluse_client::now_ms();
        let report = self.import_report(finished_ms);

        let (source_as_of, import_result) = self.source_clock(result);
        let stopped = matches!(end, Err(Halt::Cancelled));
        // A cancel that came after the phases still closes with a mark.
        let cancelled = stopped || self.cx.cancel.is_cancelled();
        let reports = self.c.snapshot.is_some() && !self.c.idle && !stopped;
        if let Some(w) = self.writer.as_ref() {
            // A run that finishes seals when an entry stands unsealed, as its
            // import report does.
            let seals = !cancelled && (reports || w.status().unsealed);
            if seals && let Err(e) = self.signer.check() {
                return Err(Error::InvalidKey(format!("device secret: {e}")));
            }
        }
        if let Some(w) = self.writer.as_mut() {
            if cancelled && matches!(result, RunResult::Ok | RunResult::OkMediaWaiting) {
                (result, reason) = (RunResult::Unfinished, Some(Reason::Cancelled));
            }
            let mut closed = Ok(());
            if reports {
                let entry = proto::Entry {
                    kind: Some(proto::entry::Kind::ImportReport(report.clone())),
                };
                closed = w.append(&entry.encode_to_vec(), finished_ms);
            }
            let closed = closed
                .and_then(|()| w.set_source(source_as_of, import_result))
                .and_then(|()| {
                    let end = if cancelled {
                        RunEnd::Cancelled
                    } else {
                        RunEnd::Finished
                    };
                    w.finish(end, inkluse_client::now_ms())
                });
            match closed {
                Ok(()) => self.state.phone_clock_ms = Some(finished_ms),
                // The closing checkpoint is in the outbox; the next run
                // sends it.
                Err(inkluse_client::Error::Transport(_) | inkluse_client::Error::Cancelled) => {
                    self.state.phone_clock_ms = Some(finished_ms);
                    if result != RunResult::Failed {
                        (result, reason) = match result {
                            RunResult::Unfinished => (result, reason),
                            _ => (RunResult::Failed, Some(Reason::VaultUnreachable)),
                        };
                    }
                }
                Err(e) if result != RunResult::Failed => match self.vault(e) {
                    Halt::Fail(r) => (result, reason) = (RunResult::Failed, Some(r)),
                    Halt::Full(code) => {
                        self.c.full = Some(self.full(&code));
                        (result, reason) = (RunResult::Failed, Some(Reason::ArchiveFull));
                    }
                    _ => {}
                },
                Err(_) => {}
            }
            // What the vault acknowledged goes into the index now; what it
            // could not take is learned by the next run.
            if let Err(Halt::Local(e)) = self.feed_own() {
                return Err(Error::Storage(e));
            }
        }

        let outcome = RunOutcome {
            result,
            reason,
            report: self.run_report(),
            diagnostic: self.diagnostic(result, reason),
        };
        if self.mode != Mode::Check {
            self.remember(result, reason, outcome.diagnostic.clone())?;
        }
        Ok(outcome)
    }

    /// The source clock and last result the closing checkpoint carries.
    fn source_clock(&self, result: RunResult) -> (i64, ImportResult) {
        let at = if self.c.text_through {
            self.c.snapshot.as_ref().map(|p| p.backup_time_ms)
        } else {
            None
        }
        .or(self.state.source_clock_ms)
        .unwrap_or(0);
        let r = match result {
            RunResult::Ok => ImportResult::Ok,
            RunResult::OkMediaWaiting => ImportResult::OkMediaIncomplete,
            RunResult::Waiting => ImportResult::Waiting,
            RunResult::Failed => ImportResult::Failed,
            RunResult::Unfinished if self.c.text_through => ImportResult::OkMediaIncomplete,
            RunResult::Unfinished => self
                .state
                .last_import
                .and_then(|i| ImportResult::try_from(i).ok())
                .unwrap_or(ImportResult::None),
        };
        (at, r)
    }

    /// Persists what the status and the next run read.
    fn remember(
        &mut self,
        result: RunResult,
        reason: Option<Reason>,
        diagnostic: Option<String>,
    ) -> Result<(), Error> {
        self.record(result, reason, Some(0))?;
        self.state
            .ended(result, diagnostic, inkluse_client::now_ms());
        self.state.save(self.cx.dir)
    }

    /// Persists how far the import got as a stop at this point would leave
    /// it, `unsent` bytes of media still to go (none before the media phase
    /// counted them: the media waiting stays as last noted). A process that
    /// ends without closing the run (swiped away, killed by the system, a
    /// crash) leaves a status that says the import stopped with what waits,
    /// and a next run that continues from here. The diagnostic and since when
    /// a state only the person can end stands are the closing run's to change.
    fn note(&mut self, unsent: Option<u64>) -> Result<(), Error> {
        if self.mode == Mode::Check {
            return Ok(());
        }
        self.noted = Some(Instant::now());
        // The account the last closed run read stays until this one closes:
        // a run's report compares the backup's with it.
        let account = self.state.account.clone();
        self.record(RunResult::Unfinished, Some(Reason::Cancelled), unsent)?;
        self.state.account = account;
        self.state.save(self.cx.dir)
    }

    /// [`Run::note`] once `keep_progress_seconds` have passed since the last
    /// time, for a phase that goes on.
    fn note_in_time(&mut self, unsent: impl FnOnce() -> Option<u64>) -> Step {
        let every = self.cx.config.keep_progress();
        if self.noted.is_some_and(|t| t.elapsed() < every) {
            return Ok(());
        }
        self.note_now(unsent())
    }

    /// [`Run::note`] as a step of a phase.
    fn note_now(&mut self, unsent: Option<u64>) -> Step {
        self.note(unsent).map_err(|e| match e {
            Error::Storage(e) => Halt::Local(e),
            e => Halt::Local(e.to_string()),
        })
    }

    /// Sets what the status and the next run read for a run that ends with
    /// `result`, `unsent` bytes of media besides those the run counted as
    /// waiting; with none, the media waiting stays as it was.
    fn record(
        &mut self,
        result: RunResult,
        reason: Option<Reason>,
        unsent: Option<u64>,
    ) -> Result<(), Error> {
        let tag_hex = self.c.snapshot.as_ref().map(|p| hex_encode(&p.tag));
        let (_, import_result) = self.source_clock(result);
        let st = &mut self.state;
        st.last_result = Some(result);
        st.last_reason = reason;
        st.archive_full = self
            .c
            .full
            .clone()
            .filter(|_| reason == Some(Reason::ArchiveFull));
        st.last_import = Some(import_result as i32);
        if let Some(p) = &self.c.snapshot {
            st.account = Some(hex_encode(&p.backup_id));
            if self.c.text_through {
                st.source_clock_ms = Some(
                    st.source_clock_ms
                        .map_or(p.backup_time_ms, |c| c.max(p.backup_time_ms)),
                );
                st.breaker = None;
                self.replica
                    .remember_snapshot(&SnapshotSeen {
                        tag: p.tag,
                        name: p.name.clone(),
                        backup_time_ms: p.backup_time_ms,
                        text_archived: true,
                        complete: p.complete,
                    })
                    .map_err(|e| Error::Storage(e.to_string()))?;
            }
            if self.c.media_through {
                st.media_done = tag_hex;
            }
            if self.p.scan_done {
                st.frames_left_out = self.p.scan.failed.values().sum();
            }
            let s = &self.p.scan;
            let left =
                (s.messages_new + s.messages_changed + s.other_new).saturating_sub(self.p.written);
            st.waiting = match unsent {
                Some(unsent) => crate::Waiting {
                    messages: 0,
                    media_bytes: self.c.waiting_bytes + self.c.waiting_for_signal_bytes + unsent,
                    media_bytes_for_signal: self.c.waiting_for_signal_bytes,
                },
                None => st.waiting,
            };
            st.waiting.messages = if self.c.text_through { 0 } else { left };
            if !self.c.idle {
                if self.c.read_failed {
                    Passes::forget(self.cx.dir)?;
                } else {
                    self.p.save(self.cx.dir, &self.chats_key)?;
                }
            }
        }
        Ok(())
    }

    fn import_report(&self, finished_ms: i64) -> proto::ImportReport {
        let p = self.c.snapshot.as_ref();
        let s = &self.p.scan;
        let mut skipped: Vec<proto::Skipped> = s
            .skipped
            .iter()
            .flat_map(|(what, reasons)| {
                reasons.iter().map(|(reason, count)| proto::Skipped {
                    what: what.clone(),
                    reason: reason.clone(),
                    count: *count,
                })
            })
            .collect();
        skipped.extend(s.failed.iter().map(|(rule, count)| proto::Skipped {
            what: "frame".into(),
            reason: rule.clone(),
            count: *count,
        }));
        proto::ImportReport {
            started_at_ms: self.started_ms,
            finished_at_ms: finished_ms,
            snapshot: p.map(|p| p.name.clone()).unwrap_or_default(),
            snapshot_created_at_ms: p.map_or(0, |p| p.backup_time_ms),
            observations_written: self.c.written,
            observations_known: s.known,
            media_written: self.c.media_uploaded,
            media_referenced: self.c.media_referenced,
            media_missing: self.c.missing,
            chats: s
                .chats
                .iter()
                .filter_map(|(key, c)| {
                    Some(proto::ChatCount {
                        chat: Some(stable::parse(key)?),
                        messages: c.messages,
                        first_sent_ms: c.first_sent_ms.unwrap_or(0),
                        last_sent_ms: c.last_sent_ms.unwrap_or(0),
                        timed_messages: c.timed,
                        skipped_by_policy: c.skipped_by_policy,
                    })
                })
                .collect(),
            skipped,
            dry_run: self.mode == Mode::Check,
            source_version: self.c.signal_version.clone().unwrap_or_default(),
            messages_new: self.messages().0,
            messages_changed: self.messages().1,
            unknown_removed: s
                .unknown
                .iter()
                .map(|(path, count)| proto::FieldCount {
                    path: path.clone(),
                    count: *count,
                })
                .collect(),
            media_bytes_waiting: self.c.waiting_bytes + self.c.waiting_for_signal_bytes,
            media_bytes_waiting_for_signal: self.c.waiting_for_signal_bytes,
            snapshot_complete: p.is_some_and(|p| p.complete),
            media_not_on_phone: self.c.not_on_phone,
            media_damaged: self.c.damaged,
            breaker: self.c.breaker.map(|b| proto::Breaker {
                known_messages: b.known,
                changed_messages: b.changed,
                sample_size: self.c.changed_written,
            }),
            past_breaker: self.c.past_breaker,
        }
    }

    /// New and changed messages: those a check counted, those an import
    /// wrote. A run that continues an earlier one's passes counts only its
    /// own.
    fn messages(&self) -> (u64, u64) {
        match self.mode {
            Mode::Check => (self.p.scan.messages_new, self.p.scan.messages_changed),
            Mode::Import(_) => (self.c.messages_new, self.c.messages_changed),
        }
    }

    /// What the vault's `code` for a full archive is told with: the
    /// archive's numbers after a quota, read from the vault.
    fn full(&self, code: &str) -> ArchiveFull {
        let room = if code == "quota_exceeded" {
            self.store.tenant_summary().ok().and_then(|s| s.quota)
        } else {
            None
        };
        ArchiveFull {
            code: code.to_owned(),
            room,
        }
    }

    fn frames_refused(&self) -> u64 {
        self.p.scan.failed.values().sum()
    }

    fn run_report(&self) -> RunReport {
        let p = self.c.snapshot.as_ref();
        RunReport {
            snapshot_written_at_ms: p.map(|p| p.backup_time_ms),
            signal_version: self.c.signal_version.clone().filter(|v| !v.is_empty()),
            messages_new: self.messages().0,
            messages_changed: self.messages().1,
            observations_written: self.c.written,
            media_uploaded: self.c.media_uploaded,
            bytes_sent: self.c.bytes_sent,
            media_not_on_phone: self.c.not_on_phone,
            media_waiting_for_signal: self.c.waiting_for_signal,
            media_missing: self.c.missing,
            media_damaged: self.c.damaged,
            media_refused: self.c.refused_files,
            frames_refused: self.frames_refused(),
            unknown_field_kinds: self.p.scan.unknown.len() as u64,
            account_changed: match (p, &self.state.account) {
                (Some(p), Some(a)) => *a != hex_encode(&p.backup_id),
                _ => false,
            },
            breaker: self.c.breaker,
            first_look: self.c.first_look.clone(),
        }
    }

    /// The diagnostic of a run that could not read Signal's folder as it
    /// expects, or that refused frames.
    fn diagnostic(&self, result: RunResult, reason: Option<Reason>) -> Option<String> {
        let reading = matches!(
            reason,
            Some(
                Reason::UnreadableBackup
                    | Reason::WrongSignalKey
                    | Reason::CannotReadFolder
                    | Reason::CannotReadWhileLocked
                    | Reason::SourceChanged
                    | Reason::Breaker
            )
        );
        if !(reading && result == RunResult::Failed) && self.p.scan.failed.is_empty() {
            return None;
        }
        let mut d = Diagnostic::new(self.cx.software, self.c.step);
        d.rule = self.c.rule.clone();
        d.signal_version = self.c.signal_version.clone();
        d.frames = self.c.kinds.clone();
        d.failed = self.p.scan.failed.clone();
        d.unknown = self.p.scan.unknown.clone();
        d.describe_folder(self.source);
        Some(d.to_text())
    }
}

/// A failure of the writer's files as [`Error::Storage`]: an input/output
/// error reduced to its kind, without the path it names.
fn storage(e: inkluse_client::Error) -> Error {
    match e {
        inkluse_client::Error::Io { source, .. } => Error::Storage(source.kind().to_string()),
        e => Error::Storage(e.to_string()),
    }
}

/// A refusal's rule, without the local number it names.
fn rule(e: &inkluse_model::Error) -> String {
    use inkluse_model::Error as E;
    match e {
        E::UnresolvedRef { kind, .. } => format!("unresolved {} reference", kind.as_str_name()),
        E::AmbiguousRef { kind, .. } => format!("{} defined twice", kind.as_str_name()),
        other => other.to_string(),
    }
}

/// The vault refused one request for a reason of the request (a size, a
/// quota), not of the sign-in or the rate: the next file may go through.
fn refused_by_the_vault(e: &inkluse_client::Error) -> bool {
    matches!(e, inkluse_client::Error::Vault { status, .. }
        if (400..500).contains(status) && !matches!(status, 401 | 403 | 429))
}

/// Counts one thing the scan left out.
fn skip(s: &mut crate::state::ScanCounts, what: &str, why: &str) {
    *s.skipped
        .entry(what.to_owned())
        .or_default()
        .entry(why.to_owned())
        .or_default() += 1;
}

/// Whether a frame may define a local number ([`SnapshotBuilder::add_frame`]
/// reads `Frame` fields 1 to 3 only); a frame that does not parse is handed
/// over too, to fail there.
fn numbers_something(frame: &[u8]) -> bool {
    wire::parse(frame).map_or(true, |fields| {
        fields.iter().any(|f| (1..=3).contains(&f.number))
    })
}

/// `BackupInfo.version`, field 1.
fn backup_info_version(info: &[u8]) -> Option<u64> {
    wire::parse(info)
        .ok()?
        .into_iter()
        .find_map(|f| match (f.number, f.value) {
            (1, wire::Value::Varint(v)) => Some(v),
            _ => None,
        })
}

/// The name of a frame's kind in Signal's schema, or its field number.
fn frame_kind(frame: &[u8]) -> String {
    let Ok((tag, _)) = wire::read_varint(frame) else {
        return "malformed".into();
    };
    let number = (tag >> 3) as u32;
    descriptor::message("Frame")
        .get_field(number)
        .map_or_else(|| format!("Frame.{number}"), |f| f.name().to_owned())
}

/// What the files of the chosen folder take: Signal's backup, summed over
/// every level.
fn folder_bytes<S: Source>(source: &S) -> u64 {
    fn walk<S: Source>(source: &S, dir: &str, depth: u32) -> u64 {
        let Ok(entries) = source.list(dir) else {
            return 0;
        };
        entries
            .iter()
            .map(|e| {
                if !e.is_dir {
                    e.size
                } else if depth < 4 {
                    let sub = if dir.is_empty() {
                        e.name.clone()
                    } else {
                        format!("{dir}/{}", e.name)
                    };
                    walk(source, &sub, depth + 1)
                } else {
                    0
                }
            })
            .sum()
    }
    walk(source, "", 0)
}

/// The index's feed, noting whether a sync handed it anything.
struct Watch<'r> {
    feed: Feed<'r>,
    touched: bool,
}

impl Consumer for Watch<'_> {
    fn entry(&mut self, e: &VerifiedEntry<'_>) -> Result<(), ConsumerError> {
        self.touched = true;
        self.feed.entry(e)
    }

    fn sealed(&mut self, device: &DeviceId, through: Position) -> Result<(), ConsumerError> {
        self.feed.sealed(device, through)
    }

    fn redaction(&mut self, r: &VerifiedRedaction) -> Result<(), ConsumerError> {
        self.touched = true;
        self.feed.redaction(r)
    }

    fn retract(&mut self, device: &DeviceId, after: Option<Position>) -> Result<(), ConsumerError> {
        self.touched = true;
        self.feed.retract(device, after)
    }

    fn commit(&mut self, state: &[u8]) -> Result<(), ConsumerError> {
        self.feed.commit(state)
    }
}
