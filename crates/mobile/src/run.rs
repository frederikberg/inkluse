//! Import runs and the local status.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use inkluse_client::read_key::ReadKey;
use inkluse_client::store::Store;
use inkluse_client::store::http::HttpStore;
use inkluse_import as import;
use zeroize::Zeroizing;

use crate::callbacks::{AppSource, AppTokens};
use crate::{MobileError, RunListener, SETTINGS, Source, TokenProvider, millis, time};

/// The keys a run needs, handed over per run.
#[derive(uniffi::Record)]
pub struct RunKeys {
    pub read_key: String,
    pub device_secret: Vec<u8>,
    pub signal_backup_key: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RunMode {
    /// Reads Signal's folder up to the scan and reports what it found;
    /// uploads nothing.
    Check,
    Import {
        /// Media may be uploaded over a metered network.
        metered_ok: bool,
        /// Seconds the run may take, its closing checkpoint included; none
        /// runs until done or cancelled.
        budget_seconds: Option<u32>,
        /// Runs once past a tripped breaker, for the snapshot it tripped on.
        past_breaker: bool,
        /// Leaves out messages with a disappearing-message timer instead of
        /// keeping them.
        skip_disappearing: bool,
    },
}

/// The phases of a run, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RunPhase {
    /// Sends what an interrupted run left.
    Resume,
    /// Fetches statements and other devices' records.
    Learn,
    /// Picks the snapshot to read.
    Pick,
    /// First pass over the snapshot: verify and number.
    Authenticate,
    /// Second pass: count what is new and changed.
    Scan,
    /// Seals and uploads text.
    Text,
    /// Seals and uploads attachments, newest message first.
    Media,
    /// The report entry and the closing checkpoint.
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RunResult {
    /// Everything the snapshot holds that this phone can archive is archived.
    Ok,
    /// The text is archived; media waits (for Signal, for an unmetered
    /// network, for the next run). The reason says for what.
    OkMediaWaiting,
    /// Nothing to import yet: no readable snapshot.
    Waiting,
    /// Ended with work left, by cancel or on its budget; the next run
    /// continues.
    Unfinished,
    /// Ended on something the reason names.
    Failed,
}

/// Why a run ended as it did, where that needs saying.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RunReason {
    /// Signal has not written a backup into the folder.
    NoBackup,
    /// Signal is still writing its newest backup (on iOS one without its
    /// manifest, on Android a folder under a `-tmp` name): the run read the
    /// newest complete one, if any.
    SignalStillWriting,
    /// Media waits for an unmetered network.
    MeteredNetwork,
    /// Cancelled; the next run continues.
    Cancelled,
    /// The time budget ran out; the next run continues.
    BudgetSpent,
    /// More known messages would change than the import accepts without
    /// asking.
    Breaker,
    /// Another device started a new key generation.
    RotatedElsewhere,
    /// This device is revoked in the archive's device list.
    Revoked,
    /// Signal's folder is gone or cannot be listed.
    CannotReadFolder,
    /// Files exist but cannot be read while the phone is locked.
    CannotReadWhileLocked,
    /// Signal's backup does not authenticate under the stored backup key.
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
    /// The backup broke a rule of the reader; the diagnostic says which.
    UnreadableBackup,
    /// The run archived what it could read and left out frames the reader
    /// refused (`frames_refused`); an update of the app reads them from
    /// Signal's next backup.
    FramesLeftOut,
    /// Runs in the background end before getting any further: a run while
    /// the app is open goes on from there.
    BudgetTooShort,
    /// The run could not write its files on this phone (storage full, a file
    /// that cannot be written); the diagnostic says what failed.
    StorageFailed,
    /// A key the app handed over does not hold together or is of another
    /// archive.
    InvalidKey,
    /// The permission to read Signal's folder was withdrawn
    /// ([`crate::SourceError::AccessWithdrawn`]).
    FolderAccessLost,
    /// The vault has no room for what the run sends: the archive's quota or
    /// the vault's storage is full ([`LocalStatus::archive_full`]).
    ArchiveFull,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RunOutcome {
    pub result: RunResult,
    pub reason: Option<RunReason>,
    pub report: RunReport,
    /// A content-free description of what failed, made to be shared as it is.
    pub diagnostic: Option<String>,
}

/// What a run read and wrote. Counts are of this run.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RunReport {
    /// When Signal wrote the snapshot this run read.
    pub snapshot_written_at: Option<SystemTime>,
    /// The Signal version that wrote it; none where Signal does not state it.
    pub signal_version: Option<String>,
    pub messages_new: u64,
    /// Known messages with a new observation: an edit, a reaction, an
    /// attachment Signal has since downloaded.
    pub messages_changed: u64,
    pub media_uploaded: u64,
    pub bytes_sent: u64,
    /// Attachments with no copy on this phone (never downloaded, or offloaded
    /// by Signal).
    pub media_not_on_phone: u64,
    /// Attachments of a snapshot Signal is still writing.
    pub media_waiting_for_signal: u64,
    /// Attachments of a complete snapshot whose file is absent.
    pub media_missing: u64,
    /// Attachments whose file fails Signal's check or its hash.
    pub media_damaged: u64,
    /// Attachments the vault refused for a reason of its own; the next run
    /// tries them again.
    pub media_refused: u64,
    /// Frames of Signal's backup the reader refused: none of them is
    /// archived.
    pub frames_refused: u64,
    /// Kinds of fields this version does not know and left out.
    pub unknown_field_kinds: u64,
    /// The backup belongs to another Signal account than the last run's (the
    /// recovery key was rotated, or another account backs up here).
    pub account_changed: bool,
    /// Set when the breaker tripped.
    pub breaker: Option<Breaker>,
    /// Set by a check that found a complete snapshot.
    pub first_look: Option<FirstLook>,
}

/// What a check found in a complete snapshot, before anything is uploaded.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FirstLook {
    pub messages: u64,
    pub chats: u64,
    pub first_message_at: Option<SystemTime>,
    pub last_message_at: Option<SystemTime>,
    pub attachments: u64,
    pub attachment_bytes: u64,
    /// Of `attachments`, those with no copy on this phone.
    pub attachments_not_on_phone: u64,
    /// What Signal's backup folder takes on this phone.
    pub signal_backup_bytes: u64,
    pub disappearing_chats: u64,
    pub disappearing_messages: u64,
    /// What the archive stores at the vault against its quota; none when the
    /// vault states no quota or could not be asked.
    pub archive_room: Option<ArchiveRoom>,
}

/// An archive's stored bytes against its quota at the vault.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ArchiveRoom {
    pub used_bytes: u64,
    pub quota_bytes: u64,
}

/// What the vault said when a run ended with [`RunReason::ArchiveFull`].
#[derive(Debug, Clone, uniffi::Record)]
pub struct ArchiveFull {
    /// The vault's code: `quota_exceeded` (the archive's quota) or
    /// `storage_full` (the vault's own storage).
    pub code: String,
    /// The archive's numbers, after a `quota_exceeded` the vault could be
    /// asked for.
    pub room: Option<ArchiveRoom>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Breaker {
    pub known: u64,
    pub changed: u64,
}

/// The state directory's answer, with no key and no network.
#[derive(Debug, Clone, uniffi::Record)]
pub struct LocalStatus {
    /// The time of this device's newest checkpoint: every run moves it.
    pub phone_clock: Option<SystemTime>,
    /// When Signal wrote the newest snapshot whose text is archived.
    pub source_clock: Option<SystemTime>,
    pub last_result: Option<RunResult>,
    pub reason: Option<RunReason>,
    pub waiting: Waiting,
    /// Set while a tripped breaker stands.
    pub breaker: Option<Breaker>,
    /// Frames of Signal's backup the archive lacks because the reader
    /// refused them, in the last backup read through.
    pub frames_left_out: u64,
    /// The newest diagnostic a run made, kept until a run ends ok with
    /// nothing left out: what *Share diagnostic* shares, also after the app
    /// was ended.
    pub diagnostic: Option<String>,
    /// Each clock against the judge's thresholds at `now`; none before the
    /// first run.
    pub phone_clock_level: Option<ClockLevel>,
    pub source_clock_level: Option<ClockLevel>,
    /// Set while `reason` is [`RunReason::ArchiveFull`].
    pub archive_full: Option<ArchiveFull>,
    pub notify: NotifyTimes,
}

/// A clock's age against the judge's thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ClockLevel {
    Fresh,
    /// Older than the warning threshold.
    Warning,
    /// Older than the alarm threshold: its notification is due.
    Alarm,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Waiting {
    pub messages: u64,
    pub media_bytes: u64,
    /// Of `media_bytes`, what waits for Signal to finish its backup.
    pub media_bytes_for_signal: u64,
}

/// When each status notification is due, as the judge computes it. The app
/// schedules what it says and decides nothing: each is due at its time and
/// again every `repeat_every` after it, for as long as the status names it;
/// a time already past is due now.
#[derive(Debug, Clone, uniffi::Record)]
pub struct NotifyTimes {
    /// The archived backup is too old; `source_stale` says which text is
    /// due.
    pub source_stale_at: Option<SystemTime>,
    pub source_stale: SourceStale,
    /// This app has not run for too long.
    pub not_running_at: Option<SystemTime>,
    /// A state only the person can end.
    pub needs_you: Option<RunReason>,
    /// When `needs_you` began to stand.
    pub needs_you_at: Option<SystemTime>,
    pub repeat_every: Duration,
    /// How long after the newest setup step a setup left before *Start
    /// import* is reminded of (`setup_unfinished`, then every
    /// `repeat_every`).
    pub setup_reminder_after: Duration,
}

/// Why the archived backup may grow old, and so what the source-stale
/// notification says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SourceStale {
    /// The last run found no newer backup: "Signal has not written a backup
    /// since …. Open Signal → Settings → Backups."
    NoNewBackup,
    /// The last run did not get through the newest backup: "Inkluse has not
    /// archived Signal's backup since …", with the status's reason.
    ImportBehind,
}

/// The import runner over one state directory. One run at a time.
#[derive(uniffi::Object)]
pub struct Importer {
    inner: import::Importer,
}

#[uniffi::export]
impl Importer {
    /// `software` names this app and its version in the device's records, as
    /// the device list shows it ("Inkluse for iPhone 0.2.0").
    #[uniffi::constructor]
    pub fn new(state_dir: String, software: String) -> Result<Arc<Self>, MobileError> {
        Ok(Arc::new(Importer {
            inner: import::Importer::new(Path::new(&state_dir), SETTINGS, &software)?,
        }))
    }

    /// One run, blocking until it closes: done, cancelled, out of budget or
    /// failed. Every ending closes with a checkpoint, so a later run continues
    /// where this one stopped. A request the vault refuses the sign-in of is
    /// made once more with a token asked for with `force_refresh`.
    pub fn run(
        &self,
        keys: RunKeys,
        source: Arc<dyn Source>,
        tokens: Arc<dyn TokenProvider>,
        listener: Arc<dyn RunListener>,
        mode: RunMode,
    ) -> Result<RunOutcome, MobileError> {
        let read_key = Zeroizing::new(keys.read_key);
        let device_secret = Zeroizing::new(keys.device_secret);
        let backup_key = Zeroizing::new(keys.signal_backup_key);
        let keys = import::Keys {
            read_key: &read_key,
            device_secret: &device_secret,
            signal_backup_key: &backup_key,
        };
        let rk = match ReadKey::from_text(&read_key) {
            Ok(rk) if rk.vault.is_empty() => Err("the read key names no vault".to_owned()),
            Ok(rk) => Ok(rk),
            Err(e) => Err(e.to_string()),
        }
        .map_err(|detail| {
            let e = import::Error::InvalidKey(detail);
            if matches!(mode, RunMode::Import { .. }) {
                self.inner.remember_failure(&e);
            }
            MobileError::from(e)
        })?;
        crate::vault_url(&rk.vault)?;
        let timeout = self.inner.config().request_timeout();
        let listener = Listener(listener);
        let open = |req: import::StoreRequest<'_>| -> inkluse_client::Result<Box<dyn Store>> {
            let s = HttpStore::new(
                &rk.vault,
                rk.owner_anchor,
                Box::new(AppTokens::new(&tokens)),
                timeout,
            )
            .with_cancel(req.cancel);
            s.set_io_timeouts(req.io_timeouts);
            Ok(Box::new(s))
        };
        let out = self.inner.run(
            &keys,
            AppSource(source.clone()),
            &open,
            &listener,
            import_mode(mode),
        )?;
        Ok(outcome(out))
    }

    /// Ends the run in progress soon, from any thread: closes the connection
    /// in use, and the run closes with a mark. With no run in progress it ends
    /// the next run to start, so a cancel that races the start of a run is
    /// not lost; a run clears it when it returns.
    pub fn cancel(&self) {
        self.inner.cancel();
    }

    /// [`Importer::cancel`] because the system ended the time it granted
    /// (iOS: the background task's expiration handler). Runs ended so before
    /// they got any further end, after a few in a row, with
    /// [`RunReason::BudgetTooShort`]; a person's own cancel never does.
    pub fn expire(&self) {
        self.inner.expire();
    }

    /// Remembers a run the app did not start because of `reason`, which it
    /// found itself: no key in the keychain (`InvalidKey`), no sign-in
    /// (`SignedOut`), a folder permission gone (`FolderAccessLost`). The
    /// status then says it as after a run that failed so, and notifies for a
    /// reason only the person can end. `detail` goes into the diagnostic and
    /// names no content. Fails with [`MobileError::Busy`] while a run is in
    /// progress.
    pub fn remember_failure(&self, reason: RunReason, detail: String) -> Result<(), MobileError> {
        Ok(self
            .inner
            .remember_refusal(import_reason(reason), &detail)?)
    }

    /// Forgets what the runs kept for the device they wrote as: its writer,
    /// the index and the run state; the memory of the device list that owner
    /// acts keep in the same directory stays. For a phone set up again under
    /// a new device key, before its first run. Fails with
    /// [`MobileError::Busy`] while a run is in progress.
    pub fn forget_device(&self) -> Result<(), MobileError> {
        Ok(self.inner.forget_device()?)
    }

    /// The local status at `now`, from the state directory alone.
    pub fn status(&self, now: SystemTime) -> Result<LocalStatus, MobileError> {
        let s = self.inner.status(millis(now))?;
        Ok(LocalStatus {
            phone_clock: s.phone_clock_ms.and_then(time),
            source_clock: s.source_clock_ms.and_then(time),
            last_result: s.last_result.map(result),
            reason: s.reason.map(reason),
            waiting: Waiting {
                messages: s.waiting.messages,
                media_bytes: s.waiting.media_bytes,
                media_bytes_for_signal: s.waiting.media_bytes_for_signal,
            },
            breaker: s.breaker.map(breaker),
            frames_left_out: s.frames_left_out,
            diagnostic: s.diagnostic,
            phone_clock_level: s.phone_clock_level.map(level),
            source_clock_level: s.source_clock_level.map(level),
            archive_full: s.archive_full.map(|f| ArchiveFull {
                code: f.code,
                room: f.room.map(room),
            }),
            notify: NotifyTimes {
                source_stale_at: s.notify.source_stale_at_ms.and_then(time),
                source_stale: match s.notify.source_stale {
                    import::SourceStale::NoNewBackup => SourceStale::NoNewBackup,
                    import::SourceStale::ImportBehind => SourceStale::ImportBehind,
                },
                not_running_at: s.notify.not_running_at_ms.and_then(time),
                needs_you: s.notify.needs_you.map(reason),
                needs_you_at: s.notify.needs_you_at_ms.and_then(time),
                repeat_every: duration(s.notify.repeat_every_ms),
                setup_reminder_after: duration(s.notify.setup_reminder_after_ms),
            },
        })
    }
}

struct Listener(Arc<dyn RunListener>);

impl import::Listener for Listener {
    fn progress(&self, p: import::Progress) {
        let phase = match p.phase {
            import::Phase::Resume => RunPhase::Resume,
            import::Phase::Learn => RunPhase::Learn,
            import::Phase::Pick => RunPhase::Pick,
            import::Phase::Authenticate => RunPhase::Authenticate,
            import::Phase::Scan => RunPhase::Scan,
            import::Phase::Text => RunPhase::Text,
            import::Phase::Media => RunPhase::Media,
            import::Phase::Close => RunPhase::Close,
        };
        self.0
            .progress(phase, p.done, p.total, p.bytes_sent, p.bytes_total);
    }
}

fn import_mode(mode: RunMode) -> import::Mode {
    match mode {
        RunMode::Check => import::Mode::Check,
        RunMode::Import {
            metered_ok,
            budget_seconds,
            past_breaker,
            skip_disappearing,
        } => import::Mode::Import(import::ImportOptions {
            metered_ok,
            budget: budget_seconds.map(|s| Duration::from_secs(s.into())),
            past_breaker,
            skip_disappearing,
        }),
    }
}

fn result(r: import::RunResult) -> RunResult {
    match r {
        import::RunResult::Ok => RunResult::Ok,
        import::RunResult::OkMediaWaiting => RunResult::OkMediaWaiting,
        import::RunResult::Waiting => RunResult::Waiting,
        import::RunResult::Unfinished => RunResult::Unfinished,
        import::RunResult::Failed => RunResult::Failed,
    }
}

fn reason(r: import::Reason) -> RunReason {
    use import::Reason as R;
    match r {
        R::NoBackup => RunReason::NoBackup,
        R::SignalStillWriting => RunReason::SignalStillWriting,
        R::MeteredNetwork => RunReason::MeteredNetwork,
        R::Cancelled => RunReason::Cancelled,
        R::BudgetSpent => RunReason::BudgetSpent,
        R::Breaker => RunReason::Breaker,
        R::RotatedElsewhere => RunReason::RotatedElsewhere,
        R::Revoked => RunReason::Revoked,
        R::CannotReadFolder => RunReason::CannotReadFolder,
        R::CannotReadWhileLocked => RunReason::CannotReadWhileLocked,
        R::WrongSignalKey => RunReason::WrongSignalKey,
        R::SignedOut => RunReason::SignedOut,
        R::VaultUnreachable => RunReason::VaultUnreachable,
        R::VaultRefused => RunReason::VaultRefused,
        R::SourceChanged => RunReason::SourceChanged,
        R::UnreadableBackup => RunReason::UnreadableBackup,
        R::FramesLeftOut => RunReason::FramesLeftOut,
        R::BudgetTooShort => RunReason::BudgetTooShort,
        R::StorageFailed => RunReason::StorageFailed,
        R::InvalidKey => RunReason::InvalidKey,
        R::FolderAccessLost => RunReason::FolderAccessLost,
        R::ArchiveFull => RunReason::ArchiveFull,
    }
}

fn import_reason(r: RunReason) -> import::Reason {
    use import::Reason as R;
    match r {
        RunReason::NoBackup => R::NoBackup,
        RunReason::SignalStillWriting => R::SignalStillWriting,
        RunReason::MeteredNetwork => R::MeteredNetwork,
        RunReason::Cancelled => R::Cancelled,
        RunReason::BudgetSpent => R::BudgetSpent,
        RunReason::Breaker => R::Breaker,
        RunReason::RotatedElsewhere => R::RotatedElsewhere,
        RunReason::Revoked => R::Revoked,
        RunReason::CannotReadFolder => R::CannotReadFolder,
        RunReason::CannotReadWhileLocked => R::CannotReadWhileLocked,
        RunReason::WrongSignalKey => R::WrongSignalKey,
        RunReason::SignedOut => R::SignedOut,
        RunReason::VaultUnreachable => R::VaultUnreachable,
        RunReason::VaultRefused => R::VaultRefused,
        RunReason::SourceChanged => R::SourceChanged,
        RunReason::UnreadableBackup => R::UnreadableBackup,
        RunReason::FramesLeftOut => R::FramesLeftOut,
        RunReason::BudgetTooShort => R::BudgetTooShort,
        RunReason::StorageFailed => R::StorageFailed,
        RunReason::InvalidKey => R::InvalidKey,
        RunReason::FolderAccessLost => R::FolderAccessLost,
        RunReason::ArchiveFull => R::ArchiveFull,
    }
}

fn duration(ms: i64) -> Duration {
    Duration::from_millis(u64::try_from(ms).unwrap_or(0))
}

fn room(q: import::Quota) -> ArchiveRoom {
    ArchiveRoom {
        used_bytes: q.used_bytes,
        quota_bytes: q.quota_bytes,
    }
}

fn level(l: import::Level) -> ClockLevel {
    match l {
        import::Level::Fresh => ClockLevel::Fresh,
        import::Level::Warning => ClockLevel::Warning,
        import::Level::Alarm => ClockLevel::Alarm,
    }
}

fn breaker(b: import::Breaker) -> Breaker {
    Breaker {
        known: b.known,
        changed: b.changed,
    }
}

fn outcome(o: import::RunOutcome) -> RunOutcome {
    let r = o.report;
    RunOutcome {
        result: result(o.result),
        reason: o.reason.map(reason),
        report: RunReport {
            snapshot_written_at: r.snapshot_written_at_ms.and_then(time),
            signal_version: r.signal_version,
            messages_new: r.messages_new,
            messages_changed: r.messages_changed,
            media_uploaded: r.media_uploaded,
            bytes_sent: r.bytes_sent,
            media_not_on_phone: r.media_not_on_phone,
            media_waiting_for_signal: r.media_waiting_for_signal,
            media_missing: r.media_missing,
            media_damaged: r.media_damaged,
            media_refused: r.media_refused,
            frames_refused: r.frames_refused,
            unknown_field_kinds: r.unknown_field_kinds,
            account_changed: r.account_changed,
            breaker: r.breaker.map(breaker),
            first_look: r.first_look.map(|f| FirstLook {
                messages: f.messages,
                chats: f.chats,
                first_message_at: f.first_message_at_ms.and_then(time),
                last_message_at: f.last_message_at_ms.and_then(time),
                attachments: f.attachments,
                attachment_bytes: f.attachment_bytes,
                attachments_not_on_phone: f.attachments_not_on_phone,
                signal_backup_bytes: f.signal_backup_bytes,
                disappearing_chats: f.disappearing_chats,
                disappearing_messages: f.disappearing_messages,
                archive_room: f.archive_room.map(room),
            }),
        },
        diagnostic: o.diagnostic,
    }
}
