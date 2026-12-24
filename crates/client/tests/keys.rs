//! What a vault can do around the keys, and what the clients make of it: a
//! rotation hidden from a phone, the cut of a lost phone's revocation chosen
//! by what the vault shows a new phone, and a stream whose newest seal ages
//! under fresh marks.

mod support;

use inkluse_client::Error;
use inkluse_client::clocks::{Health, Level};
use inkluse_client::owner::{self, OtherAction, Owner, enrol, rotate};
use inkluse_client::read_key::ReadKey;
use inkluse_client::reader::{Finding, Reader, ReaderConfig};
use inkluse_client::status::{Memory, Outcome, StatusConfig, status};
use inkluse_client::store::folder::{FolderMode, FolderStore};
use inkluse_client::store::{
    BatchAnswer, BlobId, BlobInfo, BlobPage, ChunkAnswer, RecordPage, StatementRef, Store,
    StoredHead, TenantSummary,
};
use inkluse_client::writer::{DeviceWriter, WriterConfig};
use inkluse_core::directory::Revocation;
use inkluse_core::keys::{DeviceId, OwnerAnchor, ReaderKey};
use inkluse_core::proto::ImportResult;
use inkluse_core::record::{Header, Kind};
use support::*;

/// A vault that shows another seal of one device as its newest (none with
/// `None`), and otherwise serves everything as it is.
struct OldSeal<'a> {
    inner: &'a dyn Store,
    device: DeviceId,
    seal: Option<Vec<u8>>,
}

impl Store for OldSeal<'_> {
    fn owner_anchor(&self) -> &OwnerAnchor {
        self.inner.owner_anchor()
    }
    fn location(&self) -> String {
        self.inner.location()
    }
    fn list_statements(&self, class: &str) -> inkluse_client::Result<Vec<StatementRef>> {
        self.inner.list_statements(class)
    }
    fn get_statement(
        &self,
        c: &str,
        n: &str,
        v: Option<u64>,
    ) -> inkluse_client::Result<Option<Vec<u8>>> {
        self.inner.get_statement(c, n, v)
    }
    fn put_statement(&self, s: &[u8]) -> inkluse_client::Result<()> {
        self.inner.put_statement(s)
    }
    fn append_batch(&self, d: &DeviceId, r: &[Vec<u8>]) -> inkluse_client::Result<BatchAnswer> {
        self.inner.append_batch(d, r)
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
        let mut s = self.inner.tenant_summary()?;
        for st in &mut s.streams {
            if st.device == self.device {
                st.newest_seal = self.seal.clone();
            }
        }
        Ok(s)
    }
}

/// A place over any store.
struct At<'a>(&'a dyn Store);

impl owner::Place for At<'_> {
    fn store(&self) -> &dyn Store {
        self.0
    }
    fn address(&self) -> String {
        String::new()
    }
    fn exists(&self) -> inkluse_client::Result<bool> {
        Ok(true)
    }
    fn create(&self, _: &Owner, _: i64) -> inkluse_client::Result<()> {
        Ok(())
    }
    fn allow_writer(&self, _: &DeviceId) -> inkluse_client::Result<()> {
        Ok(())
    }
}

/// A reader of a computer's local copy: one that has no memory yet.
fn reader(keys: Vec<ReaderKey>) -> Reader {
    Reader::new(
        ReaderConfig {
            owner_anchor: world().oa,
            keys,
            floor: None,
            page_size: 100,
        },
        None,
    )
    .unwrap()
}

fn status_config() -> StatusConfig {
    StatusConfig {
        owner_anchor: world().oa,
        thresholds: THRESHOLDS,
        page_size: 100,
    }
}

fn folder(dir: &std::path::Path) -> FolderStore {
    FolderStore::create(dir.join("folder"), &world().oa, FolderMode::Vault).unwrap()
}

/// The judged health of device a in a sync report.
fn health_of(report: &inkluse_client::reader::SyncReport) -> Health {
    let a = inkluse_core::text::hex_encode(&world().a_id());
    report
        .devices
        .iter()
        .find(|d| d.device == a)
        .unwrap()
        .verdict
        .health
}

/// The vault keeps showing the phone the device list from before a
/// rotation done on the computer, for a week of nightly runs: the phone
/// writes on in the old generation, which the read key from before the
/// rotation reads. Sync and status say so; a phone that moved, or one that
/// lacks the new generation's key and writes its one failed seal, does not
/// trip it.
#[test]
fn a_rotation_hidden_from_a_phone_is_noticed() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let folder = folder(tmp.path());
    let o = Owner::new(w.root.clone());
    let mut memory = Memory::new(&w.oa);
    let enrolled = enrol(&folder, &o, &w.a.key_set(), &[], &mut memory, T0).unwrap();
    let old = ReadKey::from_text(&enrolled.read_key).unwrap();

    let sd = writer_dir(tmp.path(), "a");
    let mut now = T0 + HOUR;
    {
        let mut wr = DeviceWriter::open(&sd, &folder, &w.a, old.keys.clone(), config()).unwrap();
        wr.start(now).unwrap();
        write(&mut wr, "before", 2, &mut now);
        wr.finish(RunEnd::Finished, now).unwrap();
    }
    let honest = tmp.path().join("honest");
    copy_tree(&sd, &honest);
    let without_key = tmp.path().join("without-key");
    copy_tree(&sd, &without_key);

    // The read key leaked; the owner rotates on the computer.
    now += HOUR;
    let rotated_at = now;
    let new = rotate(&folder, &o, &mut memory, now).unwrap();
    assert_eq!(new.generation, 2);
    let new = ReadKey::from_text(&new.read_key).unwrap();
    let copies = tmp.path().join("copies");
    copy_tree(folder.root(), &copies);

    let hidden = Wrap::new(&folder);
    *hidden.directory_limit.lock().unwrap() = Box::new(|| Some(1));
    {
        let mut wr = DeviceWriter::open(&sd, &hidden, &w.a, old.keys.clone(), config()).unwrap();
        for night in 0..7 {
            now += 24 * HOUR;
            wr.set_source(now - HOUR, ImportResult::Ok).unwrap();
            wr.start(now).unwrap();
            write(
                &mut wr,
                &format!("after the rotation, night {night}"),
                1,
                &mut now,
            );
            wr.finish(RunEnd::Finished, now).unwrap();
        }
    }
    let last = Header::parse(records_of(&folder, &w.a_id()).last().unwrap()).unwrap();
    assert_eq!(last.generation, 1, "the phone never left generation 1");

    let mut computer = reader(new.keys.clone());
    let mut copy = Collect::default();
    let report = sync(&folder, &mut computer, &mut copy, now).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(
        matches!(
            health_of(&report),
            Health::Judged {
                behind_rotation: true,
                ..
            }
        ),
        "{:?}",
        health_of(&report)
    );
    let st = status(&folder, &status_config(), &mut memory, now).unwrap();
    assert_eq!(st.outcome(), Outcome::BehindRotation, "{:?}", st.devices);
    // Within the warning threshold after the rotation it is not yet said.
    let early = status(
        &folder,
        &status_config(),
        &mut Memory::new(&w.oa),
        rotated_at + 47 * HOUR,
    )
    .unwrap();
    assert!(
        early.devices.iter().all(|d| !matches!(
            d.verdict.health,
            Health::Judged {
                behind_rotation: true,
                ..
            }
        )),
        "{:?}",
        early.devices
    );

    // The honest phone, shown the device list, moves to generation 2.
    let honest_vault = FolderStore::open(&copies, FolderMode::Vault).unwrap();
    let mut later = rotated_at + 24 * HOUR;
    {
        let mut wr =
            DeviceWriter::open(&honest, &honest_vault, &w.a, new.keys.clone(), config()).unwrap();
        wr.set_source(later - HOUR, ImportResult::Ok).unwrap();
        wr.start(later).unwrap();
        write(&mut wr, "moved", 1, &mut later);
        wr.finish(RunEnd::Finished, later).unwrap();
    }
    let mut computer = reader(new.keys.clone());
    let report = sync(
        &honest_vault,
        &mut computer,
        &mut Collect::default(),
        later + DAY,
    )
    .unwrap();
    assert!(matches!(
        health_of(&report),
        Health::Judged {
            behind_rotation: false,
            failed: false,
            ..
        }
    ));
}

/// A phone that sees the rotation but holds no key of the new generation
/// writes one failed seal in the old one: that is the failed state, not a
/// rotation it did not see.
#[test]
fn a_phone_without_the_new_key_is_failed_not_behind() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let folder = folder(tmp.path());
    let o = Owner::new(w.root.clone());
    let mut memory = Memory::new(&w.oa);
    let enrolled = enrol(&folder, &o, &w.a.key_set(), &[], &mut memory, T0).unwrap();
    let old = ReadKey::from_text(&enrolled.read_key).unwrap();
    let sd = writer_dir(tmp.path(), "a");
    let mut now = T0 + HOUR;
    let mut wr = DeviceWriter::open(&sd, &folder, &w.a, old.keys.clone(), config()).unwrap();
    wr.set_source(now, ImportResult::Ok).unwrap();
    wr.start(now).unwrap();
    write(&mut wr, "before", 1, &mut now);
    wr.finish(RunEnd::Finished, now).unwrap();
    let new = rotate(&folder, &o, &mut memory, now + HOUR).unwrap();
    now += 5 * DAY;
    assert!(matches!(
        wr.start(now),
        Err(Error::NoKeyForGeneration { generation: 2 })
    ));
    let new = ReadKey::from_text(&new.read_key).unwrap();
    let report = sync(&folder, &mut reader(new.keys), &mut Collect::default(), now).unwrap();
    assert!(matches!(
        health_of(&report),
        Health::Judged {
            failed: true,
            behind_rotation: false,
            ..
        }
    ));
}

/// Three sealed nights, all of them in the computer's copy; the phone is
/// lost, and the new phone is shown night one's seal as the newest.
fn three_nights(dir: &std::path::Path) -> (FolderStore, Vec<Vec<u8>>, Reader, Collect, i64) {
    let w = world();
    let folder = folder(dir);
    let o = Owner::new(w.root.clone());
    let enrolled = enrol(
        &folder,
        &o,
        &w.a.key_set(),
        &[],
        &mut Memory::new(&w.oa),
        T0,
    )
    .unwrap();
    let keys = ReadKey::from_text(&enrolled.read_key).unwrap().keys;
    let sd = writer_dir(dir, "a");
    let mut wr = DeviceWriter::open(&sd, &folder, &w.a, keys.clone(), config()).unwrap();
    let mut now = T0;
    for night in ["night one", "night two", "night three"] {
        now += HOUR;
        wr.start(now).unwrap();
        write(&mut wr, night, 2, &mut now);
        wr.finish(RunEnd::Finished, now).unwrap();
    }
    drop(wr);
    let seals: Vec<Vec<u8>> = records_of(&folder, &w.a_id())
        .into_iter()
        .filter(|r| Header::parse(r).unwrap().kind == Kind::Seal)
        .collect();
    assert_eq!(seals.len(), 3);
    let mut computer = reader(keys);
    let mut copy = Collect::default();
    let report = sync(&folder, &mut computer, &mut copy, now).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(copy.texts(&w.a_id()).len(), 6);
    (folder, seals, computer, copy, now)
}

/// The owner signs the cut the vault chose; the computer's copy keeps every
/// entry and its sync stops with the finding until the owner accepts the
/// revocation, which then retracts.
#[test]
fn a_cut_below_a_verified_seal_waits_for_the_owner() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let (folder, seals, mut computer, mut copy, now) = three_nights(tmp.path());
    let lying = OldSeal {
        inner: &folder,
        device: w.a_id(),
        seal: Some(seals[0].clone()),
    };
    let o = Owner::new(w.root.clone());
    enrol(
        &At(&lying),
        &o,
        &w.b.key_set(),
        &[(w.a_id(), OtherAction::Revoke)],
        &mut Memory::new(&w.oa),
        now + HOUR,
    )
    .unwrap();

    match sync(&folder, &mut computer, &mut copy, now + 2 * HOUR) {
        Err(Error::Alarm(why)) => assert!(why.contains("Nothing was removed"), "{why}"),
        other => panic!("{:?}", other.map(|r| r.findings)),
    }
    assert!(copy.retracted.is_empty());
    assert_eq!(copy.texts(&w.a_id()).len(), 6, "the copy keeps every entry");

    // Again from what was committed: the same stop, with the finding.
    let mut again = Reader::new(
        ReaderConfig {
            owner_anchor: w.oa,
            keys: vec![w.rk1.clone(), w.rk2.clone()],
            floor: None,
            page_size: 100,
        },
        copy.state.as_deref(),
    )
    .unwrap();
    assert!(matches!(
        sync(&folder, &mut again, &mut copy, now + 3 * HOUR),
        Err(Error::Alarm(_))
    ));

    // The owner accepts it: the copy loses what came after night one.
    again.accept_revocation(w.a_id());
    let report = sync(&folder, &mut again, &mut copy, now + 3 * HOUR).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(copy.texts(&w.a_id()), ["night one 0", "night one 1"]);
}

/// A vault that shows a new phone no seal of a stream it holds records of:
/// the act refuses to sign "no valid seal"; signed anyway at the cut the
/// owner was shown, the computer keeps its copy until it accepts.
#[test]
fn no_valid_seal_for_a_stream_with_records_is_refused_unless_asked_for() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let (folder, seals, mut computer, mut copy, now) = three_nights(tmp.path());
    let lying = OldSeal {
        inner: &folder,
        device: w.a_id(),
        seal: None,
    };
    let o = Owner::new(w.root.clone());
    let refused = enrol(
        &At(&lying),
        &o,
        &w.b.key_set(),
        &[(w.a_id(), OtherAction::Revoke)],
        &mut Memory::new(&w.oa),
        now + HOUR,
    );
    assert!(
        matches!(&refused, Err(Error::Alarm(why)) if why.contains("no valid seal")),
        "{:?}",
        refused.map(|_| ())
    );
    assert_eq!(
        inkluse_client::directory::current_version(&folder).unwrap(),
        Some(1)
    );

    // A cut the owner was shown is signed only if the vault still shows it.
    let night_two = Header::parse(&seals[1]).unwrap().position();
    let moved = enrol(
        &At(&lying),
        &o,
        &w.b.key_set(),
        &[(w.a_id(), OtherAction::RevokeAt(Some(night_two)))],
        &mut Memory::new(&w.oa),
        now + HOUR,
    );
    assert!(matches!(moved, Err(Error::Alarm(_))));

    enrol(
        &At(&lying),
        &o,
        &w.b.key_set(),
        &[(w.a_id(), OtherAction::RevokeAt(None))],
        &mut Memory::new(&w.oa),
        now + HOUR,
    )
    .unwrap();
    let dir = inkluse_client::directory::fetch_versions(&folder, &w.oa, None, 0, 2)
        .unwrap()
        .pop()
        .unwrap()
        .0;
    assert_eq!(
        dir.device(&w.a_id()).unwrap().revoked,
        Some(Revocation::NoValidSeal)
    );
    match sync(&folder, &mut computer, &mut copy, now + 2 * HOUR) {
        Err(Error::Alarm(why)) => assert!(why.contains("with no valid seal"), "{why}"),
        other => panic!("{:?}", other.map(|r| r.findings)),
    }
    assert_eq!(copy.texts(&w.a_id()).len(), 6);
    computer.accept_revocation(w.a_id());
    sync(&folder, &mut computer, &mut copy, now + 2 * HOUR).unwrap();
    assert!(copy.texts(&w.a_id()).is_empty());
}

/// An honest revocation at the newest seal retracts what came after it
/// without asking: nothing verified in full is cut.
#[test]
fn a_cut_at_the_newest_verified_seal_needs_no_confirmation() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let (folder, _, mut computer, mut copy, now) = three_nights(tmp.path());
    owner::retire(
        &folder,
        &Owner::new(w.root.clone()),
        &w.a_id(),
        OtherAction::Revoke,
        &mut Memory::new(&w.oa),
        now + HOUR,
    )
    .unwrap();
    let report = sync(&folder, &mut computer, &mut copy, now + 2 * HOUR).unwrap();
    assert!(
        !report
            .findings
            .iter()
            .any(|f| matches!(f, Finding::RevocationBelowSeal { .. })),
        "{:?}",
        report.findings
    );
    assert_eq!(copy.texts(&w.a_id()).len(), 6);
}

/// Nightly runs with nothing new: a writer that closes them with marks only
/// lets the seal clock age to its alarm under a fresh phone clock; the
/// writer as configured seals once its newest seal is a week old.
#[test]
fn the_seal_clock_bounds_a_stream_of_marks() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    for (seal_every_ms, sealed_again) in [(i64::MAX, false), (7 * DAY, true)] {
        let dir = tmp.path().join(format!("every-{seal_every_ms}"));
        let folder = folder(&dir);
        let o = Owner::new(w.root.clone());
        let mut memory = Memory::new(&w.oa);
        let enrolled = enrol(&folder, &o, &w.a.key_set(), &[], &mut memory, T0).unwrap();
        let keys = ReadKey::from_text(&enrolled.read_key).unwrap().keys;
        let sd = writer_dir(&dir, "a");
        let cfg = WriterConfig {
            seal_every_ms,
            ..config()
        };
        let mut wr = DeviceWriter::open(&sd, &folder, &w.a, keys, cfg).unwrap();
        let mut now = T0 + HOUR;
        wr.set_source(now, ImportResult::Ok).unwrap();
        wr.start(now).unwrap();
        write(&mut wr, "first", 1, &mut now);
        wr.finish(RunEnd::Finished, now).unwrap();
        let first_seal = now;
        for _ in 0..15 {
            now += DAY;
            wr.set_source(now - HOUR, ImportResult::Ok).unwrap();
            wr.finish(RunEnd::Finished, now).unwrap();
        }
        let seals: Vec<i64> = records_of(&folder, &w.a_id())
            .iter()
            .filter(|r| Header::parse(r).unwrap().kind == Kind::Seal)
            .map(|r| {
                inkluse_core::record::Record::parse(r)
                    .unwrap()
                    .checkpoint_msg()
                    .unwrap()
                    .wall_time_ms
            })
            .collect();
        let st = status(&folder, &status_config(), &mut memory, now + HOUR).unwrap();
        let seal = match st.devices[0].verdict.health {
            Health::Judged { seal, device, .. } => {
                assert_eq!(device, Level::Fresh);
                seal
            }
            other => panic!("{other:?}"),
        };
        if sealed_again {
            assert!(
                seals
                    .iter()
                    .any(|t| *t > first_seal + 7 * DAY && *t <= first_seal + 8 * DAY),
                "{seals:?}"
            );
            assert_eq!(seal, Level::Fresh);
            assert_eq!(st.outcome(), Outcome::Ok);
        } else {
            assert_eq!(seals, [first_seal]);
            assert_eq!(seal, Level::Alarm);
            assert_eq!(st.outcome(), Outcome::Stale);
        }
    }
}
