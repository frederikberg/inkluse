//! A small tenant for the tests: owner, two devices, directory versions
//! signed once per test binary, and a consumer that keeps what it is handed.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use inkluse_client::clocks::{SealClass, Thresholds};
use inkluse_client::reader::{
    Consumer, ConsumerError, EntryContent, Reader, ReaderConfig, SyncReport, VerifiedEntry,
    VerifiedRedaction,
};
use inkluse_client::store::Store;
use inkluse_client::writer::{DeviceWriter, WriterConfig};
use inkluse_core::keys::{ArchiveKey, DeviceId, KeySet, OwnerAnchor, ReaderKey, tenant_id};
use inkluse_core::proto;
use inkluse_core::record::{Kind, Pin, Position};
use inkluse_core::sig::Signer;
use inkluse_core::statement::{pin_of, sign_statement};
pub use inkluse_core::writer::RunEnd;
use inkluse_core::writer::{check_run, stands_unsealed};
use inkluse_core::{Label, h2};
use prost::Message;

pub const T0: i64 = 1_796_083_200_000;
pub const MIN: i64 = 60_000;
pub const HOUR: i64 = 3_600_000;

pub const DAY: i64 = 24 * HOUR;

pub const THRESHOLDS: Thresholds = Thresholds {
    warning_ms: 48 * HOUR,
    alarm_ms: 72 * HOUR,
    seal_warning_ms: 10 * DAY,
    seal_alarm_ms: 14 * DAY,
    skew_ms: 5 * MIN,
};

pub struct World {
    pub root: ArchiveKey,
    pub owner: Signer,
    pub oa: OwnerAnchor,
    pub tenant: [u8; 16],
    pub a: Signer,
    pub b: Signer,
    pub rk1: ReaderKey,
    pub rk2: ReaderKey,
    /// v1: generation 1, both devices active.
    pub d1: Vec<u8>,
    /// v2: generation 2 active, 1 retired.
    pub d2: Vec<u8>,
}

fn seeded(name: &str) -> Signer {
    let h = |p: &str| {
        h2(Label::new("test")
            .field(name.as_bytes())
            .field(p.as_bytes())
            .as_bytes())
    };
    let s24 = |p: &str| -> [u8; 24] { h(p)[..24].try_into().unwrap() };
    Signer::from_seeds(
        &h("ed")[..32].try_into().unwrap(),
        &[s24("a"), s24("b"), s24("c")],
        &[s24("d"), s24("e"), s24("f")],
    )
}

pub fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let root = ArchiveKey::from_bytes([7 ^ 9; 64]);
        let owner = root.authority().owner_signer();
        let oa = owner.key_set().owner_anchor();
        let tenant = tenant_id(&oa);
        let a = seeded("device a");
        let b = seeded("device b");
        let rk1 = root.reader_key(1).unwrap();
        let rk2 = root.reader_key(2).unwrap();
        let mut w = World {
            root,
            owner,
            oa,
            tenant,
            a,
            b,
            rk1,
            rk2,
            d1: Vec::new(),
            d2: Vec::new(),
        };
        w.d1 = w.directory(1, &[(1, true)], &[], None);
        w.d2 = w.directory(2, &[(1, false), (2, true)], &[], Some(&w.d1));
        w
    })
}

/// How a device appears in a directory version built by [`World::directory`].
pub enum Revoked {
    At(Position, [u8; 128]),
    None,
}

impl World {
    pub fn devices(&self) -> [KeySet; 2] {
        [self.a.key_set(), self.b.key_set()]
    }

    pub fn a_id(&self) -> DeviceId {
        self.a.key_set().device_id()
    }

    pub fn b_id(&self) -> DeviceId {
        self.b.key_set().device_id()
    }

    pub fn pin(&self, statement: &[u8]) -> Pin {
        pin_of(&proto::Statement::decode(statement).unwrap())
    }

    /// A directory version listing both devices; `revoked` names device b's
    /// revocation.
    pub fn directory(
        &self,
        version: u64,
        generations: &[(u32, bool)],
        revoked: &[(DeviceId, Revoked)],
        prev: Option<&[u8]>,
    ) -> Vec<u8> {
        self.directory_of(&self.devices(), version, generations, revoked, prev)
    }

    /// A directory version listing only `listed` devices.
    pub fn directory_of(
        &self,
        listed: &[KeySet],
        version: u64,
        generations: &[(u32, bool)],
        revoked: &[(DeviceId, Revoked)],
        prev: Option<&[u8]>,
    ) -> Vec<u8> {
        let devices = listed
            .iter()
            .map(|k| {
                let id = k.device_id();
                let rev = revoked.iter().find(|(d, _)| *d == id).map(|(_, r)| r);
                proto::Device {
                    id: id.to_vec().into(),
                    role: proto::Role::Importer as i32,
                    keys: Some(k.to_proto()),
                    watched: true,
                    status: if rev.is_some() {
                        proto::DeviceStatus::Revoked
                    } else {
                        proto::DeviceStatus::Active
                    } as i32,
                    revoked_at: rev.map(|r| match r {
                        Revoked::At(p, rh) => {
                            proto::device::RevokedAt::LastValidSeal(proto::RecordRef {
                                r#gen: p.generation,
                                epoch: p.epoch,
                                seq: p.seq,
                                record_hash: rh.to_vec().into(),
                            })
                        }
                        Revoked::None => proto::device::RevokedAt::NoValidSeal(true),
                    }),
                    enrolled_at_ms: T0,
                }
            })
            .collect();
        let body = proto::Directory {
            owner: Some(self.owner.key_set().to_proto()),
            generations: generations
                .iter()
                .map(|(n, a)| proto::Generation {
                    number: *n,
                    status: if *a {
                        proto::GenerationStatus::Active
                    } else {
                        proto::GenerationStatus::Retired
                    } as i32,
                })
                .collect(),
            devices,
            issued_at_ms: T0,
            prev_hash: prev
                .map(|p| h2(&proto::Statement::decode(p).unwrap().body).to_vec())
                .unwrap_or_default()
                .into(),
        }
        .encode_to_vec();
        self.statement("directory", "main", version, body)
    }

    /// The version after `prev` with generation 1 active, both devices
    /// listed, and `unwatched` not watched.
    pub fn directory_unwatched(
        &self,
        version: u64,
        unwatched: &[DeviceId],
        prev: &[u8],
    ) -> Vec<u8> {
        let mut body = proto::Directory::decode(
            proto::Statement::decode(
                self.directory(version, &[(1, true)], &[], Some(prev))
                    .as_slice(),
            )
            .unwrap()
            .body,
        )
        .unwrap();
        for d in &mut body.devices {
            d.watched = !unwatched.iter().any(|u| d.id.as_ref() == u.as_slice());
        }
        self.statement("directory", "main", version, body.encode_to_vec())
    }

    pub fn statement(&self, class: &str, name: &str, version: u64, body: Vec<u8>) -> Vec<u8> {
        sign_statement(&self.owner, &self.tenant, class, name, version, body, true)
            .unwrap()
            .encode_to_vec()
    }

    pub fn reader(&self, keys: Vec<ReaderKey>, state: Option<&[u8]>) -> Reader {
        Reader::new(
            ReaderConfig {
                owner_anchor: self.oa,
                keys,
                floor: Some(self.pin(&self.d1)),
                page_size: 7,
            },
            state,
        )
        .unwrap()
    }
}

pub fn config() -> WriterConfig {
    WriterConfig {
        software: "test 0".into(),
        batch_bytes: 4096,
        seal_every_ms: 7 * DAY,
    }
}

/// A fresh state directory for a device under `dir`.
pub fn writer_dir(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    DeviceWriter::init(&p).unwrap();
    p
}

pub fn entry(text: &str) -> Vec<u8> {
    proto::Entry {
        kind: Some(proto::entry::Kind::Observation(proto::Observation {
            raw: text.as_bytes().to_vec().into(),
            ..Default::default()
        })),
    }
    .encode_to_vec()
}

pub fn text_of(entry: &[u8]) -> String {
    match proto::Entry::decode(entry).unwrap().kind {
        Some(proto::entry::Kind::Observation(o)) => String::from_utf8(o.raw.to_vec()).unwrap(),
        Some(_) => "<another kind>".into(),
        None => "<empty>".into(),
    }
}

/// Keeps every entry by position, applies retractions, remembers redactions.
#[derive(Default)]
pub struct Collect {
    pub entries: BTreeMap<(DeviceId, Position), (String, SealClass)>,
    pub redactions: Vec<VerifiedRedaction>,
    pub retracted: Vec<(DeviceId, Option<Position>)>,
    pub state: Option<Vec<u8>>,
    pub handed: usize,
}

impl Consumer for Collect {
    fn entry(&mut self, e: &VerifiedEntry<'_>) -> Result<(), ConsumerError> {
        self.handed += 1;
        let text = match e.content {
            EntryContent::Opened(b) => text_of(b),
            EntryContent::Redacted => "<redacted>".into(),
            EntryContent::Unreadable => "<unreadable>".into(),
            EntryContent::NoKey => "<no key>".into(),
        };
        let before = self.entries.insert((e.device, e.position), (text, e.class));
        assert!(
            before.is_none_or(|(t, _)| t == "<no key>"),
            "an entry was handed over twice"
        );
        Ok(())
    }
    fn sealed(&mut self, device: &DeviceId, through: Position) -> Result<(), ConsumerError> {
        for ((d, p), (_, c)) in self.entries.iter_mut() {
            if d == device && *p <= through {
                *c = SealClass::Full;
            }
        }
        Ok(())
    }
    fn redaction(&mut self, r: &VerifiedRedaction) -> Result<(), ConsumerError> {
        for (d, p, _) in &r.targets {
            if let Some(e) = self.entries.get_mut(&(*d, *p)) {
                e.0 = "<redacted>".into();
            }
        }
        self.redactions.push(r.clone());
        Ok(())
    }
    fn retract(&mut self, device: &DeviceId, after: Option<Position>) -> Result<(), ConsumerError> {
        self.entries
            .retain(|(d, p), _| d != device || after.is_some_and(|a| *p <= a));
        self.retracted.push((*device, after));
        Ok(())
    }
    fn commit(&mut self, state: &[u8]) -> Result<(), ConsumerError> {
        self.state = Some(state.to_vec());
        Ok(())
    }
}

impl Collect {
    pub fn texts(&self, device: &DeviceId) -> Vec<String> {
        self.entries
            .iter()
            .filter(|((d, _), _)| d == device)
            .map(|(_, (t, _))| t.clone())
            .collect()
    }
}

/// Syncs a fresh or persisted reader and returns the report.
pub fn sync(
    store: &dyn Store,
    reader: &mut Reader,
    c: &mut Collect,
    now: i64,
) -> inkluse_client::Result<SyncReport> {
    reader.sync(store, c, &THRESHOLDS, now)
}

/// Writes `n` entries named `<prefix> i` and flushes them, one minute apart.
pub fn write(w: &mut DeviceWriter<'_>, prefix: &str, n: usize, now: &mut i64) {
    for i in 0..n {
        *now += MIN;
        w.append(&entry(&format!("{prefix} {i}")), *now).unwrap();
    }
    *now += MIN;
    w.flush(*now).unwrap();
}

/// Delegates to a store; `on_append` may replace the answer to a batch after
/// the inner store handled it (the write landed, the answer did not),
/// `directory_limit`, asked at every directory listing, hides the directory
/// versions above what it answers until the next listing, and `on_chunk`,
/// asked with each chunk's index before it is passed on, may fail it.
pub struct Wrap<'a> {
    pub inner: &'a dyn Store,
    pub on_chunk: std::sync::Mutex<Box<dyn FnMut(u32) -> inkluse_client::Result<()> + Send + 'a>>,
    pub directory_limit: std::sync::Mutex<Box<dyn FnMut() -> Option<u64> + Send + 'a>>,
    shown: std::sync::Mutex<Option<u64>>,
    pub on_append: std::sync::Mutex<
        Box<
            dyn FnMut(
                    inkluse_client::store::BatchAnswer,
                ) -> inkluse_client::Result<inkluse_client::store::BatchAnswer>
                + Send
                + 'a,
        >,
    >,
}

impl<'a> Wrap<'a> {
    pub fn new(inner: &'a dyn Store) -> Self {
        Wrap {
            inner,
            on_append: std::sync::Mutex::new(Box::new(Ok)),
            on_chunk: std::sync::Mutex::new(Box::new(|_| Ok(()))),
            directory_limit: std::sync::Mutex::new(Box::new(|| None)),
            shown: std::sync::Mutex::new(None),
        }
    }
}

use inkluse_client::store::{
    BatchAnswer, BlobId, BlobInfo, BlobPage, ChunkAnswer, RecordPage, StatementRef, StoredHead,
    TenantSummary,
};

impl Store for Wrap<'_> {
    fn owner_anchor(&self) -> &OwnerAnchor {
        self.inner.owner_anchor()
    }
    fn location(&self) -> String {
        self.inner.location()
    }
    fn list_statements(&self, class: &str) -> inkluse_client::Result<Vec<StatementRef>> {
        let mut listed = self.inner.list_statements(class)?;
        if class == "directory" {
            let limit = (self.directory_limit.lock().unwrap())();
            *self.shown.lock().unwrap() = limit;
            for s in &mut listed {
                s.version = limit.map_or(s.version, |l| s.version.min(l));
            }
        }
        Ok(listed)
    }
    fn get_statement(
        &self,
        c: &str,
        n: &str,
        v: Option<u64>,
    ) -> inkluse_client::Result<Option<Vec<u8>>> {
        let shown = *self.shown.lock().unwrap();
        if c == "directory" && shown.is_some_and(|l| v.is_none_or(|v| v > l)) {
            return match v {
                None => self.inner.get_statement(c, n, shown),
                Some(_) => Ok(None),
            };
        }
        self.inner.get_statement(c, n, v)
    }
    fn put_statement(&self, s: &[u8]) -> inkluse_client::Result<()> {
        self.inner.put_statement(s)
    }
    fn append_batch(&self, d: &DeviceId, r: &[Vec<u8>]) -> inkluse_client::Result<BatchAnswer> {
        let a = self.inner.append_batch(d, r)?;
        (self.on_append.lock().unwrap())(a)
    }
    fn stream_head(&self, d: &DeviceId) -> inkluse_client::Result<Option<StoredHead>> {
        self.inner.stream_head(d)
    }
    fn list_records(&self, after: &str, limit: u32) -> inkluse_client::Result<RecordPage> {
        self.inner.list_records(after, limit)
    }
    fn put_chunk(
        &self,
        d: &DeviceId,
        b: &BlobId,
        i: u32,
        s: &[u8],
    ) -> inkluse_client::Result<ChunkAnswer> {
        (self.on_chunk.lock().unwrap())(i)?;
        self.inner.put_chunk(d, b, i, s)
    }
    fn complete_blob(
        &self,
        b: &BlobId,
        n: u32,
        hc: &[u8; 128],
    ) -> inkluse_client::Result<BlobInfo> {
        self.inner.complete_blob(b, n, hc)
    }
    fn list_blobs(&self, after: &str, limit: u32) -> inkluse_client::Result<BlobPage> {
        self.inner.list_blobs(after, limit)
    }
    fn get_blob(
        &self,
        b: &BlobId,
        off: u64,
    ) -> inkluse_client::Result<Option<Box<dyn std::io::Read + Send + '_>>> {
        self.inner.get_blob(b, off)
    }
    fn tenant_summary(&self) -> inkluse_client::Result<TenantSummary> {
        self.inner.tenant_summary()
    }
}

/// A folder vault under `dir` holding directory version 1.
pub fn store_v1(dir: &Path) -> inkluse_client::store::folder::FolderStore {
    let s = inkluse_client::store::folder::FolderStore::create(
        dir.join("store"),
        &world().oa,
        inkluse_client::store::folder::FolderMode::Vault,
    )
    .unwrap();
    s.put_statement(&world().d1).unwrap();
    s
}

/// Every record of `device` the store serves, in stream order.
pub fn records_of(store: &dyn Store, device: &DeviceId) -> Vec<Vec<u8>> {
    store
        .list_records("", u32::MAX)
        .unwrap()
        .records
        .into_iter()
        .filter_map(|s| match s {
            inkluse_client::store::Served::Record(r) => Some(r),
            inkluse_client::store::Served::Tombstone(_) => None,
        })
        .filter(|r| inkluse_core::record::Header::parse(r).unwrap().device == *device)
        .collect()
}

/// Checks each epoch of `records` against the writer rule with the run end
/// `ends` gives, in order; `None` marks an epoch that is not a run (one a
/// generation change closes). Returns whether an entry stands unsealed
/// after the last.
pub fn check_runs(records: &[Vec<u8>], ends: &[Option<RunEnd>]) -> bool {
    let mut epochs: Vec<&[Vec<u8>]> = Vec::new();
    let mut start = 0;
    for (i, r) in records.iter().enumerate() {
        if i > 0 && inkluse_core::record::Header::parse(r).unwrap().kind == Kind::Open {
            epochs.push(&records[start..i]);
            start = i;
        }
    }
    epochs.push(&records[start..]);
    assert_eq!(epochs.len(), ends.len(), "one end per epoch");
    let mut unsealed = false;
    for (i, (epoch, end)) in epochs.iter().zip(ends).enumerate() {
        unsealed = match end {
            Some(end) => check_run(unsealed, false, epoch, *end)
                .unwrap_or_else(|e| panic!("epoch {i}, {end:?}: {e}")),
            None => epoch.iter().fold(unsealed, |u, r| {
                stands_unsealed(u, inkluse_core::record::Header::parse(r).unwrap().kind)
            }),
        };
    }
    unsealed
}

/// Copies a directory tree (a writer's state, a store).
pub fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), &target).unwrap();
        }
    }
}
