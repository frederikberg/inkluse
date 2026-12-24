//! A phone for the tests: a synthetic Signal folder, an archive this device
//! is enrolled in (a folder vault, or the mock vault over HTTP), an importer
//! over its own state directory, and a reader of what the vault holds.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use inkluse_client::mock::{Gate, MockVault};
use inkluse_client::owner::{self, Owner};
use inkluse_client::read_key::ReadKey;
use inkluse_client::reader::{
    Consumer, ConsumerError, EntryContent, Reader, ReaderConfig, SyncReport, VerifiedEntry,
    VerifiedRedaction,
};
use inkluse_client::status::Memory;
use inkluse_client::store::folder::{FolderMode, FolderStore};
use inkluse_client::store::http::{HttpStore, StaticToken};
use inkluse_client::store::{Served, Store};
use inkluse_core::keys::{ArchiveKey, DeviceId};
use inkluse_core::proto;
use inkluse_core::record::{Header, Kind, Position};
use inkluse_core::sig::Signer;
use inkluse_fixtures::signal_folder::{Changes, Night, Profile, Shape, SignalFolder};
use inkluse_import::{Importer, Keys, Listener, Mode, OpenStore, RunOutcome, StoreRequest, Tables};
use inkluse_signal_backup::PathSource;
use prost::Message;

pub const CHANGES: Changes = Changes {
    new: 5,
    changed: 3,
    volatile: 4,
};

pub const NO_CHANGES: Changes = Changes {
    new: 0,
    changed: 0,
    volatile: 0,
};

/// The bundled settings with `overrides` (JSON5 keys and values) applied.
pub fn settings(overrides: &[(&str, serde_json::Value)]) -> String {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/import.json5"),
    )
    .unwrap();
    let mut v: serde_json::Value = serde_json5::from_str(&text).unwrap();
    for (k, val) in overrides {
        assert!(v.get(k).is_some(), "{k} is not a setting");
        v[k] = val.clone();
    }
    v.to_string()
}

pub enum Vault {
    Folder,
    Mock,
}

pub struct World {
    pub tmp: tempfile::TempDir,
    pub signal: SignalFolder,
    pub owner: Owner,
    pub device: Signer,
    pub read_key: String,
    pub importer: Importer,
    pub mock: Option<MockVault>,
}

pub const TOKEN: &str = "t";

impl World {
    pub fn new(vault: Vault) -> Self {
        Self::with(vault, Profile::standard(), &[])
    }

    pub fn with(vault: Vault, profile: Profile, overrides: &[(&str, serde_json::Value)]) -> Self {
        Self::of_archive([3; 64], vault, profile, overrides)
    }

    /// [`World::with`] for the archive of `archive_key`.
    pub fn of_archive(
        archive_key: [u8; 64],
        vault: Vault,
        profile: Profile,
        overrides: &[(&str, serde_json::Value)],
    ) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let signal = SignalFolder::new(&tmp.path().join("phone"), profile).unwrap();
        let owner = Owner::new(ArchiveKey::from_bytes(archive_key));
        let folder = FolderStore::create(
            tmp.path().join("vault"),
            &owner.owner_anchor,
            FolderMode::Vault,
        )
        .unwrap();
        let mock = match vault {
            Vault::Folder => None,
            Vault::Mock => Some(
                MockVault::start(
                    &tmp.path().join("vault"),
                    &owner.owner_anchor,
                    TOKEN,
                    Gate::Unauthorized,
                )
                .unwrap(),
            ),
        };
        let device = Signer::generate();
        let enrolled = owner::enrol(
            &folder,
            &owner,
            &device.key_set(),
            &[],
            &mut Memory::new(&owner.owner_anchor),
            inkluse_client::now_ms(),
        )
        .unwrap();
        let importer = Importer::new(
            &tmp.path().join("state"),
            &settings(overrides),
            "inkluse-import tests",
        )
        .unwrap();
        World {
            read_key: enrolled.read_key.to_string(),
            tmp,
            signal,
            owner,
            device,
            importer,
            mock,
        }
    }

    /// The importer measures its budget against `clock`; `overrides` as in
    /// [`World::with`].
    pub fn clocked(
        mut self,
        overrides: &[(&str, serde_json::Value)],
        clock: inkluse_import::Clock,
    ) -> Self {
        let dir = self.tmp.path().join("state");
        self.importer = Importer::new(&dir, &settings(overrides), "inkluse-import tests")
            .unwrap()
            .with_clock(clock);
        self
    }

    pub fn tables(mut self, t: Tables) -> Self {
        let dir = self.tmp.path().join("state");
        self.importer = Importer::new(&dir, &settings(&[]), "inkluse-import tests")
            .unwrap()
            .with_tables(t);
        self
    }

    /// A new importer over the same state directory, as after the app was
    /// ended and started again.
    pub fn restart(&mut self) {
        self.importer = Importer::new(
            &self.tmp.path().join("state"),
            &settings(&[]),
            "inkluse-import tests",
        )
        .unwrap();
    }

    pub fn phone(&self) -> PathBuf {
        self.tmp.path().join("phone")
    }

    pub fn night(&self, n: u32, changes: &Changes, shape: Shape) -> Night {
        self.signal.write_night(n, changes, shape).unwrap()
    }

    pub fn vault_store(&self) -> FolderStore {
        FolderStore::open(self.tmp.path().join("vault"), FolderMode::Vault).unwrap()
    }

    pub fn open_store(&self) -> Box<OpenStore<'_>> {
        let vault = self.tmp.path().join("vault");
        let oa = self.owner.owner_anchor;
        let url = self.mock.as_ref().map(MockVault::url);
        Box::new(
            move |req: StoreRequest<'_>| -> inkluse_client::Result<Box<dyn Store>> {
                Ok(match &url {
                    None => Box::new(FolderStore::open(&vault, FolderMode::Vault)?),
                    Some(url) => {
                        let s = HttpStore::new(
                            url,
                            oa,
                            Box::new(StaticToken(TOKEN.into())),
                            Duration::from_secs(300),
                        )
                        .with_cancel(req.cancel);
                        s.set_io_timeouts(req.io_timeouts);
                        Box::new(s)
                    }
                })
            },
        )
    }

    pub fn keys(&self) -> (String, Vec<u8>, [u8; 32]) {
        (
            self.read_key.clone(),
            self.device.to_secret_bytes().to_vec(),
            self.signal.backup_key,
        )
    }

    pub fn run(&self, mode: Mode) -> RunOutcome {
        self.run_with(&(), mode)
    }

    pub fn run_with(&self, listener: &dyn Listener, mode: Mode) -> RunOutcome {
        self.run_through(&*self.open_store(), listener, mode)
    }

    pub fn run_through(
        &self,
        open: &OpenStore<'_>,
        listener: &dyn Listener,
        mode: Mode,
    ) -> RunOutcome {
        self.try_run(open, listener, mode).unwrap()
    }

    pub fn try_run(
        &self,
        open: &OpenStore<'_>,
        listener: &dyn Listener,
        mode: Mode,
    ) -> Result<RunOutcome, inkluse_import::Error> {
        let (rk, ds, sk) = self.keys();
        self.importer.run(
            &Keys {
                read_key: &rk,
                device_secret: &ds,
                signal_backup_key: &sk,
            },
            PathSource::new(self.phone()),
            open,
            listener,
            mode,
        )
    }

    /// The store of [`World::open_store`], every listing of records logged
    /// in `log`.
    pub fn logged_store<'a>(&'a self, log: &'a Listings) -> Box<OpenStore<'a>> {
        self.logged(log, false)
    }

    /// [`World::logged_store`] that answers every stream head with "no
    /// stream", as a vault that kept nothing of what it acknowledged.
    pub fn forgetful_store<'a>(&'a self, log: &'a Listings) -> Box<OpenStore<'a>> {
        self.logged(log, true)
    }

    fn logged<'a>(&'a self, log: &'a Listings, no_heads: bool) -> Box<OpenStore<'a>> {
        let open = self.open_store();
        Box::new(
            move |req: StoreRequest<'_>| -> inkluse_client::Result<Box<dyn Store + 'a>> {
                Ok(Box::new(Logged {
                    inner: open(req)?,
                    log,
                    no_heads,
                }))
            },
        )
    }

    pub fn device_id(&self) -> DeviceId {
        self.device.key_set().device_id()
    }

    /// The snapshot `name`'s `main` in the phone's folder.
    pub fn main_path(&self, name: &str) -> PathBuf {
        self.phone().join("SignalBackups").join(name).join("main")
    }

    /// Everything the vault holds, verified and opened with the read key.
    pub fn archive(&self) -> Archive {
        let rk = ReadKey::from_text(&self.read_key).unwrap();
        let store = self.vault_store();
        let mut reader = Reader::new(
            ReaderConfig {
                owner_anchor: rk.owner_anchor,
                keys: rk.keys.clone(),
                floor: rk.floor,
                page_size: 50,
            },
            None,
        )
        .unwrap();
        let mut a = Archive::default();
        a.report = Some(
            reader
                .sync(
                    &store,
                    &mut a,
                    &inkluse_import::Config::parse(&settings(&[]))
                        .unwrap()
                        .thresholds(),
                    inkluse_client::now_ms(),
                )
                .unwrap(),
        );
        a.checkpoints = checkpoints(&store, &self.device.key_set().device_id());
        a
    }
}

/// What a vault holds, opened.
#[derive(Default)]
pub struct Archive {
    pub report: Option<SyncReport>,
    /// Observations in stream order: identity and whether it is of a message.
    pub observations: Vec<([u8; 64], bool, Vec<u8>)>,
    /// Signal's plaintext hash of each media entry, in stream order.
    pub media: Vec<Vec<u8>>,
    /// The blob id of each media entry, in stream order.
    pub media_blobs: Vec<Vec<u8>>,
    /// Every observation of a message: chat, author, sent time, `raw`.
    pub messages: Vec<(proto::StableId, proto::StableId, u64, Vec<u8>)>,
    pub reports: Vec<proto::ImportReport>,
    /// Kinds of this device's records by epoch, in order.
    pub checkpoints: Vec<Vec<Kind>>,
}

impl Archive {
    pub fn identities(&self) -> BTreeSet<[u8; 64]> {
        self.observations.iter().map(|o| o.0).collect()
    }

    pub fn media_hashes(&self) -> BTreeSet<Vec<u8>> {
        self.media.iter().cloned().collect()
    }

    /// Message observations, others.
    pub fn counts(&self) -> (usize, usize) {
        let m = self.observations.iter().filter(|o| o.1).count();
        (m, self.observations.len() - m)
    }

    pub fn findings_clean(&self) -> bool {
        self.report.as_ref().is_some_and(|r| r.findings.is_empty())
    }
}

impl Consumer for Archive {
    fn entry(&mut self, e: &VerifiedEntry<'_>) -> Result<(), ConsumerError> {
        let EntryContent::Opened(bytes) = e.content else {
            return Err("an entry did not open".into());
        };
        match proto::Entry::decode(bytes)?.kind {
            Some(proto::entry::Kind::Observation(o)) => {
                use inkluse_model::project::{Projection, Ref, project};
                let projected = project(&o);
                let message = matches!(projected, Ok(Projection::Message(_)));
                if let Ok(Projection::Message(m)) = projected
                    && let (Ref::Stable(chat), Ref::Stable(author)) = (m.chat, m.author)
                {
                    self.messages
                        .push((chat, author, m.sent_ms, o.raw.to_vec()));
                }
                self.observations.push((
                    o.identity[..].try_into().unwrap(),
                    message,
                    o.raw.to_vec(),
                ));
            }
            Some(proto::entry::Kind::Media(m)) => {
                self.media.push(m.signal_plaintext_hash.to_vec());
                self.media_blobs
                    .push(m.blob.map(|b| b.id.to_vec()).unwrap_or_default());
            }
            Some(proto::entry::Kind::ImportReport(r)) => self.reports.push(r),
            None => return Err("an empty entry".into()),
        }
        Ok(())
    }
    fn sealed(&mut self, _: &DeviceId, _: Position) -> Result<(), ConsumerError> {
        Ok(())
    }
    fn redaction(&mut self, _: &VerifiedRedaction) -> Result<(), ConsumerError> {
        Ok(())
    }
    fn retract(&mut self, _: &DeviceId, _: Option<Position>) -> Result<(), ConsumerError> {
        Ok(())
    }
    fn commit(&mut self, _: &[u8]) -> Result<(), ConsumerError> {
        Ok(())
    }
}

/// The kinds of `device`'s stored records, one list per epoch.
pub fn checkpoints(store: &dyn Store, device: &DeviceId) -> Vec<Vec<Kind>> {
    let mut by_epoch: BTreeMap<(u32, u32), Vec<(u32, Kind)>> = BTreeMap::new();
    let mut after = String::new();
    loop {
        let page = store.list_records(&after, 500).unwrap();
        for r in &page.records {
            let Served::Record(b) = r else { continue };
            let h = Header::parse(b).unwrap();
            if h.device == *device {
                by_epoch
                    .entry((h.generation, h.epoch))
                    .or_default()
                    .push((h.seq, h.kind));
            }
        }
        if page.records.is_empty() || page.next_cursor == after {
            break;
        }
        after = page.next_cursor;
    }
    by_epoch
        .into_values()
        .map(|mut v| {
            v.sort_by_key(|(seq, _)| *seq);
            v.into_iter().map(|(_, k)| k).collect()
        })
        .collect()
}

/// The first checkpoint kind of an epoch.
pub fn first_checkpoint(epoch: &[Kind]) -> Option<Kind> {
    epoch.iter().copied().find(|k| k.is_checkpoint())
}

/// Where each phase of a run began: its first progress, in order.
#[derive(Default)]
pub struct Starts(pub std::sync::Mutex<Vec<inkluse_import::Progress>>);

impl Starts {
    /// `done` at the start of `phase`, if the run reached it.
    pub fn of(&self, phase: inkluse_import::Phase) -> Option<u64> {
        let s = self.0.lock().unwrap();
        s.iter().find(|p| p.phase == phase).map(|p| p.done)
    }
}

impl Listener for Starts {
    fn progress(&self, p: inkluse_import::Progress) {
        let mut s = self.0.lock().unwrap();
        if s.last().is_none_or(|l| l.phase != p.phase) {
            s.push(p);
        }
    }
}

/// When each phase of a run began.
#[derive(Default)]
pub struct Timed(pub std::sync::Mutex<Vec<(inkluse_import::Phase, std::time::Instant)>>);

impl Timed {
    pub fn at(&self, phase: inkluse_import::Phase) -> Option<std::time::Instant> {
        let t = self.0.lock().unwrap();
        t.iter().find(|(p, _)| *p == phase).map(|(_, i)| *i)
    }

    /// From the start of `a` to the start of `b`.
    pub fn between(&self, a: inkluse_import::Phase, b: inkluse_import::Phase) -> Duration {
        self.at(b).unwrap() - self.at(a).unwrap()
    }
}

impl Listener for Timed {
    fn progress(&self, p: inkluse_import::Progress) {
        let mut t = self.0.lock().unwrap();
        if t.last().is_none_or(|(l, _)| *l != p.phase) {
            t.push((p.phase, std::time::Instant::now()));
        }
    }
}

/// A clock that moves one millisecond each time it is read. A run reads it
/// at every check between frames, snapshots, files and chunks, so a budget
/// against it counts the run's steps, whatever the machine's speed or load.
#[derive(Clone)]
pub struct Ticks {
    base: std::time::Instant,
    n: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Default for Ticks {
    fn default() -> Self {
        Ticks {
            base: std::time::Instant::now(),
            n: Default::default(),
        }
    }
}

impl Ticks {
    pub fn clock(&self) -> inkluse_import::Clock {
        let t = self.clone();
        std::sync::Arc::new(move || {
            let n = t.n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            t.base + Duration::from_millis(n)
        })
    }

    /// The readings so far.
    pub fn read(&self) -> u64 {
        self.n.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// The readings of a [`Ticks`] clock at the start of each phase.
pub struct Ticked {
    pub ticks: Ticks,
    pub at: std::sync::Mutex<Vec<(inkluse_import::Phase, u64)>>,
}

impl Ticked {
    pub fn new(ticks: &Ticks) -> Self {
        Ticked {
            ticks: ticks.clone(),
            at: Default::default(),
        }
    }

    /// Readings from the start of `a` to the start of `b`.
    pub fn between(&self, a: inkluse_import::Phase, b: inkluse_import::Phase) -> u64 {
        let at = self.at.lock().unwrap();
        let of = |p| at.iter().find(|(q, _)| *q == p).unwrap().1;
        of(b) - of(a)
    }
}

impl Listener for Ticked {
    fn progress(&self, p: inkluse_import::Progress) {
        let mut t = self.at.lock().unwrap();
        if t.last().is_none_or(|(l, _)| *l != p.phase) {
            t.push((p.phase, self.ticks.read()));
        }
    }
}

/// [`Starts`], calling `f` once `phase` reports `done` steps or more.
pub struct CancelAt<'a, F: Fn()> {
    pub phase: inkluse_import::Phase,
    pub done: u64,
    pub f: F,
    pub starts: &'a Starts,
}

impl<F: Fn()> Listener for CancelAt<'_, F> {
    fn progress(&self, p: inkluse_import::Progress) {
        self.starts.progress(p);
        if p.phase == self.phase && p.done >= self.done {
            (self.f)();
        }
    }
}

/// Every listing of records a run asked for: the device it left out, if
/// any.
#[derive(Default)]
pub struct Listings(pub std::sync::Mutex<Vec<Option<DeviceId>>>);

impl Listings {
    pub fn take(&self) -> Vec<Option<DeviceId>> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

/// A store that logs every listing of records into `log`.
pub struct Logged<'a> {
    pub inner: Box<dyn Store + 'a>,
    pub log: &'a Listings,
    pub no_heads: bool,
}

/// Calls `f` at the start of `phase`.
pub struct OnPhase<F: Fn()> {
    pub phase: inkluse_import::Phase,
    pub f: F,
}

impl<F: Fn()> Listener for OnPhase<F> {
    fn progress(&self, p: inkluse_import::Progress) {
        if p.phase == self.phase && p.done == 0 {
            (self.f)();
        }
    }
}

/// Writes snapshot `name` beside the fixture's: `night`'s frames through
/// `change`, its `BackupInfo` at `backup_time_ms`, and night's attachment
/// list. Returns the snapshot's name.
pub fn plant(
    w: &World,
    night: &Night,
    backup_time_ms: u64,
    change: &mut dyn FnMut(Vec<u8>) -> Vec<u8>,
) -> String {
    let name = inkluse_fixtures::signal_folder::snapshot_name(backup_time_ms);
    plant_as(w, night, &name, backup_time_ms, &mut |_| {}, change)
}

/// [`plant`] under the snapshot name `name`, its `BackupInfo` changed by
/// `info` as well.
pub fn plant_as(
    w: &World,
    night: &Night,
    name: &str,
    backup_time_ms: u64,
    info_change: &mut dyn FnMut(&mut inkluse_model::signal::BackupInfo),
    change: &mut dyn FnMut(Vec<u8>) -> Vec<u8>,
) -> String {
    use inkluse_model::signal;
    use inkluse_signal_backup::{BackupKey, Folder, Limits, Opened};
    let key = BackupKey::from_bytes(w.signal.backup_key);
    let folder = Folder::locate(
        PathSource::new(w.phone()),
        Limits {
            frame_bytes: 1 << 24,
            decompressed_bytes: 1 << 32,
        },
    )
    .unwrap();
    let Opened::Ready(mut s) = folder.open(&night.snapshot, &key).unwrap() else {
        panic!("not ready");
    };
    let mut info = signal::BackupInfo::decode(s.backup_info()).unwrap();
    info.backup_time_ms = backup_time_ms;
    info_change(&mut info);
    let mut frames = vec![info.encode_to_vec()];
    frames.extend(s.frames().unwrap().map(|f| change(f.unwrap())));
    let manifest: Option<Vec<String>> = s
        .manifest()
        .unwrap()
        .map(|m| m.map(|n| n.unwrap()).collect());
    let writer = inkluse_signal_backup::write::Writer::new(
        &w.phone(),
        BackupKey::from_bytes(w.signal.backup_key),
        inkluse_signal_backup::write::backup_id(&key, &w.signal.aci),
        [9; 32],
    )
    .unwrap();
    writer.snapshot(name, frames, manifest.as_deref()).unwrap();
    name.to_owned()
}

/// A chat item frame changed by `f`; other frames as they are.
pub fn on_items(
    f: impl Fn(&mut inkluse_model::signal::ChatItem),
) -> impl FnMut(Vec<u8>) -> Vec<u8> {
    use inkluse_model::signal::{self, frame};
    move |b| {
        let mut fr = signal::Frame::decode(b.as_slice()).unwrap();
        match &mut fr.item {
            Some(frame::Item::ChatItem(i)) => {
                f(i);
                fr.encode_to_vec()
            }
            _ => b,
        }
    }
}

/// How [`Flaky`] fails the call it fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    /// The request never reaches the store.
    Before,
    /// The store does what was asked; the answer is lost.
    After,
    /// The vault refuses the `n`-th chunk (counting chunks only) as a body
    /// over its size limit; the request did nothing.
    RefusedChunk,
    /// The vault refuses the `n`-th write as a record over its size limit.
    Refused,
    /// The `n`-th write finds no room, as the vault answers it: 507 with the
    /// contract's body and this code (`quota_exceeded`, `storage_full`).
    /// The summary then counts the archive's bytes at its quota.
    Full(&'static str),
}

/// The archive's bytes and quota a store behind [`Cut::Full`] reports.
pub const FULL_AT: inkluse_client::store::Quota = inkluse_client::store::Quota {
    used_bytes: 53_687_091_200,
    quota_bytes: 53_687_091_200,
};

/// A store whose `n`-th write (batch, chunk or blob completion) fails as
/// the connection or the process would.
pub struct Flaky<S> {
    pub inner: S,
    pub fail_at: usize,
    pub how: Cut,
    pub calls: std::sync::atomic::AtomicUsize,
}

impl<S: Store> Flaky<S> {
    fn write<T>(
        &self,
        chunk: bool,
        f: impl FnOnce() -> inkluse_client::Result<T>,
    ) -> inkluse_client::Result<T> {
        if self.how == Cut::RefusedChunk && !chunk {
            return f();
        }
        let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if n != self.fail_at {
            return f();
        }
        let refused = |status, code: &str, detail: &str| {
            Err(inkluse_client::Error::Vault {
                status,
                code: code.into(),
                detail: Some(detail.into()),
            })
        };
        match self.how {
            Cut::RefusedChunk => return refused(413, "body_too_large", "the limit is 1 bytes"),
            Cut::Refused => return refused(413, "record_too_large", "70000 bytes"),
            Cut::Full(code) => return refused(507, code, "1024 bytes more would exceed the quota"),
            Cut::Before | Cut::After => {}
        }
        if self.how == Cut::After {
            let _ = f();
        }
        Err(inkluse_client::Error::Transport(
            "connection dropped".into(),
        ))
    }
}

/// A folder vault behind [`Flaky`].
pub fn flaky(w: &World, fail_at: usize, how: Cut) -> Box<inkluse_import::OpenStore<'static>> {
    let vault = w.tmp.path().join("vault");
    Box::new(
        move |_: inkluse_import::StoreRequest<'_>| -> inkluse_client::Result<
            Box<dyn inkluse_client::store::Store>,
        > {
            Ok(Box::new(Flaky {
                inner: inkluse_client::store::folder::FolderStore::open(
                    &vault,
                    inkluse_client::store::folder::FolderMode::Vault,
                )?,
                fail_at,
                how,
                calls: Default::default(),
            }))
        },
    )
}

impl<S: Store> Store for Flaky<S> {
    fn owner_anchor(&self) -> &inkluse_core::keys::OwnerAnchor {
        self.inner.owner_anchor()
    }
    fn location(&self) -> String {
        self.inner.location()
    }
    fn list_statements(
        &self,
        class: &str,
    ) -> inkluse_client::Result<Vec<inkluse_client::store::StatementRef>> {
        self.inner.list_statements(class)
    }
    fn get_statement(
        &self,
        class: &str,
        name: &str,
        version: Option<u64>,
    ) -> inkluse_client::Result<Option<Vec<u8>>> {
        self.inner.get_statement(class, name, version)
    }
    fn put_statement(&self, s: &[u8]) -> inkluse_client::Result<()> {
        self.inner.put_statement(s)
    }
    fn append_batch(
        &self,
        d: &DeviceId,
        r: &[Vec<u8>],
    ) -> inkluse_client::Result<inkluse_client::store::BatchAnswer> {
        self.write(false, || self.inner.append_batch(d, r))
    }
    fn stream_head(
        &self,
        d: &DeviceId,
    ) -> inkluse_client::Result<Option<inkluse_client::store::StoredHead>> {
        self.inner.stream_head(d)
    }
    fn list_records(
        &self,
        after: &str,
        limit: u32,
    ) -> inkluse_client::Result<inkluse_client::store::RecordPage> {
        self.inner.list_records(after, limit)
    }
    fn put_chunk(
        &self,
        d: &DeviceId,
        b: &inkluse_client::store::BlobId,
        i: u32,
        s: &[u8],
    ) -> inkluse_client::Result<inkluse_client::store::ChunkAnswer> {
        self.write(true, || self.inner.put_chunk(d, b, i, s))
    }
    fn complete_blob(
        &self,
        b: &inkluse_client::store::BlobId,
        n: u32,
        hc: &[u8; 128],
    ) -> inkluse_client::Result<inkluse_client::store::BlobInfo> {
        self.write(false, || self.inner.complete_blob(b, n, hc))
    }
    fn list_blobs(
        &self,
        after: &str,
        limit: u32,
    ) -> inkluse_client::Result<inkluse_client::store::BlobPage> {
        self.inner.list_blobs(after, limit)
    }
    fn get_blob(
        &self,
        b: &inkluse_client::store::BlobId,
        offset: u64,
    ) -> inkluse_client::Result<Option<Box<dyn std::io::Read + Send + '_>>> {
        self.inner.get_blob(b, offset)
    }
    fn tenant_summary(&self) -> inkluse_client::Result<inkluse_client::store::TenantSummary> {
        let mut s = self.inner.tenant_summary()?;
        if matches!(self.how, Cut::Full(_)) {
            s.quota = Some(FULL_AT);
        }
        Ok(s)
    }
}

impl Store for Logged<'_> {
    fn owner_anchor(&self) -> &inkluse_core::keys::OwnerAnchor {
        self.inner.owner_anchor()
    }
    fn location(&self) -> String {
        self.inner.location()
    }
    fn list_statements(
        &self,
        class: &str,
    ) -> inkluse_client::Result<Vec<inkluse_client::store::StatementRef>> {
        self.inner.list_statements(class)
    }
    fn get_statement(
        &self,
        class: &str,
        name: &str,
        version: Option<u64>,
    ) -> inkluse_client::Result<Option<Vec<u8>>> {
        self.inner.get_statement(class, name, version)
    }
    fn put_statement(&self, s: &[u8]) -> inkluse_client::Result<()> {
        self.inner.put_statement(s)
    }
    fn append_batch(
        &self,
        d: &DeviceId,
        r: &[Vec<u8>],
    ) -> inkluse_client::Result<inkluse_client::store::BatchAnswer> {
        self.inner.append_batch(d, r)
    }
    fn stream_head(
        &self,
        d: &DeviceId,
    ) -> inkluse_client::Result<Option<inkluse_client::store::StoredHead>> {
        if self.no_heads {
            return Ok(None);
        }
        self.inner.stream_head(d)
    }
    fn list_records(
        &self,
        after: &str,
        limit: u32,
    ) -> inkluse_client::Result<inkluse_client::store::RecordPage> {
        self.log.0.lock().unwrap().push(None);
        self.inner.list_records(after, limit)
    }
    fn list_records_except(
        &self,
        after: &str,
        limit: u32,
        not_device: &DeviceId,
    ) -> inkluse_client::Result<inkluse_client::store::RecordPage> {
        self.log.0.lock().unwrap().push(Some(*not_device));
        self.inner.list_records_except(after, limit, not_device)
    }
    fn put_chunk(
        &self,
        d: &DeviceId,
        b: &inkluse_client::store::BlobId,
        i: u32,
        s: &[u8],
    ) -> inkluse_client::Result<inkluse_client::store::ChunkAnswer> {
        self.inner.put_chunk(d, b, i, s)
    }
    fn complete_blob(
        &self,
        b: &inkluse_client::store::BlobId,
        n: u32,
        hc: &[u8; 128],
    ) -> inkluse_client::Result<inkluse_client::store::BlobInfo> {
        self.inner.complete_blob(b, n, hc)
    }
    fn list_blobs(
        &self,
        after: &str,
        limit: u32,
    ) -> inkluse_client::Result<inkluse_client::store::BlobPage> {
        self.inner.list_blobs(after, limit)
    }
    fn get_blob(
        &self,
        b: &inkluse_client::store::BlobId,
        offset: u64,
    ) -> inkluse_client::Result<Option<Box<dyn std::io::Read + Send + '_>>> {
        self.inner.get_blob(b, offset)
    }
    fn tenant_summary(&self) -> inkluse_client::Result<inkluse_client::store::TenantSummary> {
        self.inner.tenant_summary()
    }
}
