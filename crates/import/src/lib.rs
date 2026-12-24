//! One import run: Signal's on-device backup folder, read through
//! `inkluse-signal-backup`, into sealed records and blobs written through the
//! device's writer. The phone apps (through `crates/mobile`) and the command
//! line call the same [`Importer`].
//!
//! A run ([`Importer::run`]) goes through the phases of [`Phase`]:
//! - **resume**: the writer sends what an interrupted run left in its outbox;
//! - **learn**: the index learns this device's records from the batches the
//!   vault acknowledged (verified as downloaded ones are, never downloaded
//!   back), and from the vault what other devices archived and what a
//!   redaction suppresses;
//! - **pick**: the newest snapshot by its authenticated backup time; a
//!   snapshot known by the tag at the end of its `main` is not
//!   authenticated again, and one whose text and media are archived ends the
//!   run with an idle checkpoint;
//! - **authenticate**: a first pass verifies `main` and numbers the
//!   snapshot; it decodes only the frames that define numbers;
//! - **scan**: a second pass counts what is new and what changed. The
//!   breaker stops here when too many known messages would change, and a
//!   check ends here, having uploaded nothing;
//! - **text**: a third pass seals and uploads every observation the index
//!   does not know;
//! - **media**: every attachment on the phone whose plaintext hash the
//!   index does not hold, newest message first;
//! - **close**: the import report, then the closing checkpoint by the writer
//!   rule: a seal when an entry stands unsealed, a mark otherwise, a mark
//!   after a cancel.
//!
//! Cancel and the time budget are checked between frames and between chunks;
//! a run with a budget keeps the time of a seal in reserve. A run that ends
//! inside the scan or the text pass leaves where it stopped (`passes.json`),
//! tied to the snapshot's tag: the next run over the same snapshot verifies
//! the whole of `main` to that tag in its first pass and then continues both
//! at the frame where they stopped, so a history of any size gets through on
//! budgets far shorter than its reading. An import also writes both files
//! while it goes, at its start, at the start of the text and media phases and
//! then every `keep_progress_seconds`, as a cancel at that point would leave
//! them: a process that ends without closing the run (the app swiped away or
//! killed, a crash) leaves the status of an import that stopped, with what
//! waits, and the next run continues from there. Every ending is a
//! [`RunOutcome`] with a [`Reason`] where one is due, and a failure in
//! reading Signal's folder carries a diagnostic that names rules, kinds and
//! counts, never content. [`Importer::status`] reads the state directory
//! alone.
//!
//! State directory: `writer/` (the device's writer), `index.db` (the local
//! store, profile index), `import.json` (what [`Importer::status`] answers
//! from) and `passes.json` (how far the passes over the snapshot being
//! imported got); see the `state` module for what the last two hold and how
//! a file this version cannot read is treated.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use inkluse_client::cancel::Cancel;
use inkluse_client::store::Store;
use inkluse_client::store::http::IoTimeouts;
use inkluse_model::table::{self, Table};
use inkluse_replica::Replica;

mod config;
mod diagnostic;
mod media;
mod run;
mod state;

pub use config::Config;
pub use inkluse_client::clocks::Level;
pub use inkluse_client::store::Quota;
pub use state::{ArchiveFull, LocalStatus, NotifyTimes, SourceStale, Waiting};

/// The keys a run needs, as the app hands them over.
pub struct Keys<'a> {
    /// The read key's text form, `inkluse-read-key-1…`.
    pub read_key: &'a str,
    /// The device's signing keys in their secret form.
    pub device_secret: &'a [u8],
    /// Signal's backup key, 32 bytes.
    pub signal_backup_key: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Reads Signal's folder up to the scan and reports what it found;
    /// uploads nothing.
    Check,
    Import(ImportOptions),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImportOptions {
    /// Media may be uploaded on the network the phone is on.
    pub metered_ok: bool,
    /// What the run may take, its closing checkpoint included; none runs
    /// until done or cancelled.
    pub budget: Option<Duration>,
    /// Runs past a tripped breaker, once and for the snapshot it tripped on.
    pub past_breaker: bool,
    /// Leaves out messages with a disappearing-message timer.
    pub skip_disappearing: bool,
}

/// The phases of a run, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Resume,
    Learn,
    Pick,
    Authenticate,
    Scan,
    Text,
    Media,
    Close,
}

/// Progress of a run: `done` of `total` steps of `phase` (frames, or
/// attachments), and of the bytes of attachments this run uploads. At the
/// start of a scan or text pass that continues an earlier run's, `done` is
/// where that run stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub phase: Phase,
    pub done: u64,
    pub total: u64,
    pub bytes_sent: u64,
    pub bytes_total: u64,
}

/// Called on the run's thread at the start of each phase and as it goes.
pub trait Listener {
    fn progress(&self, p: Progress);
}

impl Listener for () {
    fn progress(&self, _: Progress) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunResult {
    /// Everything the snapshot holds that this phone can archive is archived.
    Ok,
    /// The text is archived; media waits, for what the reason says.
    OkMediaWaiting,
    /// Nothing to import yet: no readable snapshot.
    Waiting,
    /// Ended with work left, by cancel or on its budget.
    Unfinished,
    Failed,
}

/// Why a run ended as it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Signal has not written a backup into the folder.
    NoBackup,
    /// Signal is still writing its newest snapshot: the run read the
    /// newest complete one, if any (the result says how far it got), or
    /// found nothing to read yet.
    SignalStillWriting,
    /// Media waits for a network it may be uploaded on.
    MeteredNetwork,
    Cancelled,
    BudgetSpent,
    /// More known messages would change than the breaker lets through.
    Breaker,
    /// Another device started a new key generation.
    RotatedElsewhere,
    /// This device is revoked in the archive's device list.
    Revoked,
    /// Signal's folder is gone or cannot be listed.
    CannotReadFolder,
    /// Files exist but cannot be read now, as while the phone is locked.
    CannotReadWhileLocked,
    /// Signal's backup does not authenticate under the backup key.
    WrongSignalKey,
    /// The vault refused the sign-in.
    SignedOut,
    /// The vault could not be reached.
    VaultUnreachable,
    /// The vault refused a write or answered something that does not
    /// verify.
    VaultRefused,
    /// A snapshot or file changed or disappeared during the run.
    SourceChanged,
    /// The backup broke a rule of the reader; the diagnostic names it. A
    /// check that refused any frame, and an import that refused more than
    /// the configured share, end with it.
    UnreadableBackup,
    /// The run archived what it could read and left out frames the reader
    /// refused ([`RunReport::frames_refused`]); the diagnostic names their
    /// rules. An update of the app reads them, from Signal's next backup.
    FramesLeftOut,
    /// Runs the system ended (on their budget, or by [`Importer::expire`])
    /// before getting any further, more than once in a row: what every run
    /// must do before it continues takes
    /// longer than the system grants. A run without a budget, while the app
    /// is open, goes on from there.
    BudgetTooShort,
    /// The run could not read or write the state directory (storage full,
    /// a file that cannot be written); the run returned
    /// [`Error::Storage`].
    StorageFailed,
    /// A key the run was handed does not hold together or is of another
    /// archive; the run returned [`Error::InvalidKey`].
    InvalidKey,
    /// The permission to read Signal's folder was withdrawn: the source
    /// answered with [`AccessWithdrawn`].
    FolderAccessLost,
    /// The vault has no room for what the run sends: the archive's quota is
    /// reached (`quota_exceeded`) or the vault's own storage is full
    /// (`storage_full`). [`LocalStatus::archive_full`] holds the vault's code
    /// and, for a quota, the archive's numbers.
    ArchiveFull,
}

impl Reason {
    /// A state only the person can end: the app notifies at once.
    pub fn needs_you(self) -> bool {
        matches!(
            self,
            Reason::Breaker
                | Reason::RotatedElsewhere
                | Reason::Revoked
                | Reason::CannotReadFolder
                | Reason::WrongSignalKey
                | Reason::SignedOut
                | Reason::UnreadableBackup
                | Reason::VaultRefused
                | Reason::FramesLeftOut
                | Reason::BudgetTooShort
                | Reason::StorageFailed
                | Reason::InvalidKey
                | Reason::FolderAccessLost
                | Reason::ArchiveFull
        )
    }
}

/// What a [`inkluse_signal_backup::Source`] puts inside the
/// `PermissionDenied` error it answers with when the permission to read the
/// folder was withdrawn, as opposed to a file that cannot be read now: the
/// run then ends with [`Reason::FolderAccessLost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the permission to read the folder was withdrawn")]
pub struct AccessWithdrawn;

impl AccessWithdrawn {
    /// The error a source answers with.
    pub fn error() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, AccessWithdrawn)
    }

    /// Whether `e` is that error.
    pub fn is(e: &std::io::Error) -> bool {
        e.get_ref().is_some_and(|i| i.is::<AccessWithdrawn>())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    pub result: RunResult,
    pub reason: Option<Reason>,
    pub report: RunReport,
    /// A content-free account of what failed, made to be shared as it is.
    pub diagnostic: Option<String>,
}

/// What a run read and wrote; counts are of this run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunReport {
    /// The snapshot's `BackupInfo.backupTimeMs`.
    pub snapshot_written_at_ms: Option<i64>,
    /// The Signal version that wrote it; none where Signal does not state it.
    pub signal_version: Option<String>,
    /// Messages the archive did not hold: those this import wrote, those a
    /// check found.
    pub messages_new: u64,
    /// Known messages with a new observation, counted as `messages_new`.
    pub messages_changed: u64,
    /// Observations sealed and handed to the writer.
    pub observations_written: u64,
    pub media_uploaded: u64,
    pub bytes_sent: u64,
    pub media_not_on_phone: u64,
    pub media_waiting_for_signal: u64,
    pub media_missing: u64,
    pub media_damaged: u64,
    /// Attachments the vault refused for a reason of its own (a quota, a
    /// size); the run went on to the next file and the next run tries them
    /// again.
    pub media_refused: u64,
    /// Frames of the snapshot the reader refused, counted by rule in the
    /// diagnostic: none of them is archived.
    pub frames_refused: u64,
    /// Kinds of fields this version does not know and left out.
    pub unknown_field_kinds: u64,
    /// The backup is of another Signal account than the last run's.
    pub account_changed: bool,
    pub breaker: Option<Breaker>,
    /// Set by a check that read a complete snapshot.
    pub first_look: Option<FirstLook>,
}

/// What a check found in a complete snapshot, before anything is uploaded.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FirstLook {
    pub messages: u64,
    pub chats: u64,
    pub first_message_at_ms: Option<i64>,
    pub last_message_at_ms: Option<i64>,
    pub attachments: u64,
    pub attachment_bytes: u64,
    pub attachments_not_on_phone: u64,
    /// What Signal's backup folder takes on this phone.
    pub signal_backup_bytes: u64,
    pub disappearing_chats: u64,
    pub disappearing_messages: u64,
    /// What the archive stores at the vault against its quota; none when the
    /// vault states no quota or could not be asked.
    pub archive_room: Option<Quota>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Breaker {
    pub known: u64,
    pub changed: u64,
}

/// What [`Importer::run`] hands the store opener: the run's cancel handle,
/// to register the store's connections with, and the timeouts of a run
/// with a budget.
pub struct StoreRequest<'a> {
    pub cancel: &'a Cancel,
    pub io_timeouts: Option<IoTimeouts>,
}

/// A call that could not be made at all. What a person can act on is a
/// [`RunOutcome`] instead.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("settings: {0}")]
    Settings(String),
    #[error("invalid key: {0}")]
    InvalidKey(String),
    /// The state directory cannot be read or written.
    #[error("storage: {0}")]
    Storage(String),
    /// The store could not be opened.
    #[error("store: {0}")]
    Store(inkluse_client::Error),
    /// A run is in progress.
    #[error("a run is in progress")]
    Busy,
}

/// The field tables a run observes under: the model's by default.
#[derive(Clone, Copy)]
pub struct Tables {
    pub current: &'static Table,
    /// Every earlier released version, newest first.
    pub earlier: &'static [&'static Table],
}

impl Default for Tables {
    fn default() -> Self {
        Tables {
            current: table::current(),
            earlier: table::earlier(),
        }
    }
}

/// Written into every open the writer makes unless the caller names its own.
pub const SOFTWARE: &str = concat!("inkluse-import ", env!("CARGO_PKG_VERSION"));

/// Opens the store a run writes to.
pub type OpenStore<'a> =
    dyn Fn(StoreRequest<'_>) -> Result<Box<dyn Store + 'a>, inkluse_client::Error> + 'a;

/// Where a run reads the time its budget runs against.
pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// The import runner over one state directory. One run at a time.
pub struct Importer {
    dir: PathBuf,
    config: Config,
    software: String,
    tables: Tables,
    clock: Clock,
    cancel: Mutex<CancelSlot>,
    running: Mutex<()>,
}

#[derive(Default)]
struct CancelSlot {
    /// A cancel came with no run in progress, at this time: it ends the next
    /// run that starts within `cancel_hold_seconds` of it. Set: it came from
    /// [`Importer::expire`].
    pending: Option<(Instant, bool)>,
    current: Option<(Cancel, Arc<AtomicBool>)>,
}

impl Importer {
    /// `settings` is the text of `config/import.json5`; `software` names this
    /// program in the device's records ("Inkluse for iPhone 0.2.0").
    pub fn new(state_dir: &Path, settings: &str, software: &str) -> Result<Self, Error> {
        Ok(Importer {
            dir: state_dir.to_path_buf(),
            config: Config::parse(settings)?,
            software: software.to_owned(),
            tables: Tables::default(),
            clock: Arc::new(Instant::now),
            cancel: Mutex::new(CancelSlot::default()),
            running: Mutex::new(()),
        })
    }

    /// Observes under other field tables than the model's current ones.
    pub fn with_tables(mut self, tables: Tables) -> Self {
        self.tables = tables;
        self
    }

    /// Measures a run's budget against `clock` instead of the system's
    /// monotonic clock.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The local store of this state directory: the index.
    pub fn index_path(&self) -> PathBuf {
        self.dir.join("index.db")
    }

    /// One run against the index in the state directory, blocking until it
    /// closes. `open_store` opens the vault the run writes to; a store on the
    /// network registers its connections with the request's cancel handle.
    ///
    /// An import that ends on [`Error::Storage`] or [`Error::InvalidKey`] is
    /// remembered as failed, with [`Reason::StorageFailed`] or
    /// [`Reason::InvalidKey`] and the error's text as its diagnostic, so that
    /// the status says it; only a state directory that cannot be written at
    /// all keeps the earlier status.
    pub fn run<S: inkluse_signal_backup::Source>(
        &self,
        keys: &Keys<'_>,
        source: S,
        open_store: &OpenStore<'_>,
        listener: &dyn Listener,
        mode: Mode,
    ) -> Result<RunOutcome, Error> {
        let _one = self.running.try_lock().map_err(|_| Error::Busy)?;
        let out = self
            .make_dir()
            .and_then(|()| {
                Replica::open_index(&self.index_path()).map_err(|e| Error::Storage(e.to_string()))
            })
            .and_then(|mut replica| {
                self.run_locked(&mut replica, keys, source, open_store, listener, mode)
            });
        self.remembered(out, mode)
    }

    /// [`Importer::run`] against a local store the caller opened: a
    /// computer's full local copy decides exactly as a phone's index.
    pub fn run_on<S: inkluse_signal_backup::Source>(
        &self,
        replica: &mut Replica,
        keys: &Keys<'_>,
        source: S,
        open_store: &OpenStore<'_>,
        listener: &dyn Listener,
        mode: Mode,
    ) -> Result<RunOutcome, Error> {
        let _one = self.running.try_lock().map_err(|_| Error::Busy)?;
        let out = self.run_locked(replica, keys, source, open_store, listener, mode);
        self.remembered(out, mode)
    }

    /// Remembers an import that could not run as [`Importer::run`] says, for
    /// a caller that refused the run before handing it over (a key it could
    /// not parse). No other error is remembered, and nothing while a run is
    /// in progress.
    pub fn remember_failure(&self, e: &Error) {
        if let Ok(_one) = self.running.try_lock() {
            self.remember_locked(e);
        }
    }

    /// Remembers an import the caller did not start for `reason`, found by
    /// itself (no key where it keeps them, no sign-in, a folder permission
    /// gone), as a failed run that ended with it: the status says it and,
    /// for a reason only the person can end, notifies. `detail` goes into
    /// the diagnostic and must name no content.
    pub fn remember_refusal(&self, reason: Reason, detail: &str) -> Result<(), Error> {
        let _one = self.running.try_lock().map_err(|_| Error::Busy)?;
        let mut d = diagnostic::Diagnostic::new(&self.software, "app");
        d.rule = Some(detail.to_owned());
        self.make_dir()?;
        let (mut st, _) = state::State::load_to_write(&self.dir)?;
        st.failed_locally(reason, d.to_text(), inkluse_client::now_ms());
        st.save(&self.dir)
    }

    /// The state directory, created readable by this user alone.
    fn make_dir(&self) -> Result<(), Error> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .map_err(|e| Error::Storage(e.kind().to_string()))
    }

    fn remembered(&self, out: Result<RunOutcome, Error>, mode: Mode) -> Result<RunOutcome, Error> {
        if let (Err(e), Mode::Import(_)) = (&out, mode) {
            self.remember_locked(e);
        }
        out
    }

    fn remember_locked(&self, e: &Error) {
        let (reason, step) = match e {
            Error::Storage(_) => (Reason::StorageFailed, "state directory"),
            Error::InvalidKey(_) => (Reason::InvalidKey, "keys"),
            _ => return,
        };
        let mut d = diagnostic::Diagnostic::new(&self.software, step);
        d.rule = Some(e.to_string());
        // A state directory that cannot be read keeps what it holds.
        if let Ok((mut st, _)) = state::State::load_to_write(&self.dir) {
            st.failed_locally(reason, d.to_text(), inkluse_client::now_ms());
            let _ = st.save(&self.dir);
        }
    }

    fn run_locked<S: inkluse_signal_backup::Source>(
        &self,
        replica: &mut Replica,
        keys: &Keys<'_>,
        source: S,
        open_store: &OpenStore<'_>,
        listener: &dyn Listener,
        mode: Mode,
    ) -> Result<RunOutcome, Error> {
        let cancel = Cancel::new();
        let expired = Arc::new(AtomicBool::new(false));
        {
            let mut slot = self.cancel.lock().expect("not poisoned");
            let hold = Duration::from_secs(self.config.cancel_hold_seconds);
            if let Some((at, by_system)) = slot.pending
                && (self.clock)().saturating_duration_since(at) <= hold
            {
                expired.store(by_system, Ordering::Relaxed);
                cancel.cancel();
            }
            slot.current = Some((cancel.clone(), expired.clone()));
        }
        let out = run::run(
            &run::Context {
                dir: &self.dir,
                config: &self.config,
                software: &self.software,
                tables: self.tables,
                clock: &*self.clock,
                cancel: &cancel,
                expired: &expired,
                listener,
            },
            replica,
            keys,
            source,
            open_store,
            mode,
        );
        let mut slot = self.cancel.lock().expect("not poisoned");
        slot.pending = None;
        slot.current = None;
        out
    }

    /// Ends the run in progress soon, from any thread: closes its
    /// connections, and the run closes with a mark. With no run in progress
    /// it ends the next run only if that run starts within
    /// `cancel_hold_seconds`: a cancel that races the start of a run is not
    /// lost, and one that comes after a run returned does not end a later
    /// run.
    pub fn cancel(&self) {
        self.end(false);
    }

    /// [`Importer::cancel`] because the system ended the time it granted the
    /// run (an iOS background task that expired): a run ended so before it
    /// got any further counts towards [`Reason::BudgetTooShort`] as one that
    /// ran out of its budget does. A person's own cancel is
    /// [`Importer::cancel`] and never counts.
    pub fn expire(&self) {
        self.end(true);
    }

    fn end(&self, by_system: bool) {
        let mut slot = self.cancel.lock().expect("not poisoned");
        match &slot.current {
            Some((c, expired)) => {
                if by_system {
                    expired.store(true, Ordering::Relaxed);
                }
                c.cancel();
            }
            None => slot.pending = Some(((self.clock)(), by_system)),
        }
    }

    /// Removes what the runs of this state directory kept for the device
    /// they wrote as: its writer, the index and the import's own files. For
    /// a phone set up again under a new device key; the index is learned
    /// again from the vault. Files of the directory the import does not
    /// write (the owner acts' memory of the device list) stay.
    pub fn forget_device(&self) -> Result<(), Error> {
        let _one = self.running.try_lock().map_err(|_| Error::Busy)?;
        let gone = |r: std::io::Result<()>| match r {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(Error::Storage(e.kind().to_string()))
            }
            _ => Ok(()),
        };
        gone(std::fs::remove_dir_all(self.dir.join("writer")))?;
        let index = self.index_path();
        for f in [
            index.clone(),
            index.with_extension("db-wal"),
            index.with_extension("db-shm"),
            index.with_extension("db-journal"),
        ] {
            gone(std::fs::remove_file(f))?;
        }
        state::forget(&self.dir)
    }

    /// The local status at `now_ms`, from the state directory alone.
    pub fn status(&self, now_ms: i64) -> Result<LocalStatus, Error> {
        let st = state::State::load(&self.dir)?;
        Ok(st.local_status(
            &self.config.thresholds(),
            self.config.notify_repeat(),
            self.config.setup_reminder(),
            now_ms,
        ))
    }
}
