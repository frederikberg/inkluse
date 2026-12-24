//! Mirroring between a vault and folders, and the keyless status check.

mod support;

use std::io::Cursor;
use std::time::Duration;

use inkluse_client::Error;
use inkluse_client::clocks::{Health, Level, SealClass};
use inkluse_client::mirror::{MirrorOptions, apply_redactions, mirror, upload_archive};
use inkluse_client::mock::{Gate, MockVault};
use inkluse_client::status::{Memory, MemoryAlarm, Outcome, StatusConfig, StatusReport, status};
use inkluse_client::store::folder::{FolderMode, FolderStore};
use inkluse_client::store::http::{HttpStore, StaticToken};
use inkluse_client::store::{Served, Store};
use inkluse_client::writer::DeviceWriter;
use inkluse_core::h2;
use inkluse_core::proto::{self, ImportResult};
use inkluse_core::record::{HEADER_LEN, Kind};
use prost::Message;
use support::*;

fn opts() -> MirrorOptions {
    MirrorOptions {
        records_after: String::new(),
        blobs_after: String::new(),
        page_size: 5,
    }
}

fn http(v: &MockVault) -> HttpStore {
    HttpStore::new(
        &v.url(),
        world().oa,
        Box::new(StaticToken("t".into())),
        Duration::from_secs(30),
    )
}

/// A vault with a batch of device a, a media entry and a seal.
fn populated(dir: &std::path::Path) -> (MockVault, i64) {
    let w = world();
    let v = MockVault::start(&dir.join("vault"), &w.oa, "t", Gate::Unauthorized).unwrap();
    v.store().put_statement(&w.d1).unwrap();
    let s = http(&v);
    let sd = writer_dir(dir, "a");
    let mut wr = DeviceWriter::open(&sd, &s, &w.a, vec![w.rk1.clone()], config()).unwrap();
    let mut now = T0;
    let blob = wr.put_blob(&mut Cursor::new(vec![3u8; 5000]), &[]).unwrap();
    write(&mut wr, "m", 3, &mut now);
    wr.append(
        &proto::Entry {
            kind: Some(proto::entry::Kind::Media(proto::Media {
                blob: Some(blob.to_proto()),
                ..Default::default()
            })),
        }
        .encode_to_vec(),
        now,
    )
    .unwrap();
    now += MIN;
    wr.finish(RunEnd::Finished, now).unwrap();
    (v, now)
}

/// Redacts device a's second entry with a statement the owner signs.
fn redact_second(s: &dyn Store, now: i64) {
    redact_second_and(s, now, Vec::new());
}

/// As [`redact_second`], the statement also naming `blobs`.
fn redact_second_and(s: &dyn Store, now: i64, blobs: Vec<[u8; 16]>) {
    let w = world();
    let page = s.list_records("", 100).unwrap();
    let inkluse_client::store::Served::Record(rec) = &page.records[2] else {
        panic!("a record")
    };
    let pos = inkluse_core::record::Header::parse(rec).unwrap().position();
    let body = proto::Redaction {
        targets: vec![proto::RedactionTarget {
            device: w.a_id().to_vec().into(),
            r#gen: pos.generation,
            epoch: pos.epoch,
            seq: pos.seq,
            body_hash: h2(&rec[HEADER_LEN..]).to_vec().into(),
        }],
        blob_ids: blobs.iter().map(|b| b.to_vec().into()).collect(),
        wall_time_ms: now,
        note_gen: 1,
        sealed_note: Vec::new().into(),
    }
    .encode_to_vec();
    s.put_statement(&w.statement("redaction", "1", 1, body))
        .unwrap();
}

fn read_all(store: &dyn Store, now: i64) -> Collect {
    let w = world();
    let mut c = Collect::default();
    let report = sync(store, &mut w.reader(vec![w.rk1.clone()], None), &mut c, now).unwrap();
    assert_eq!(report.findings, vec![], "a verified copy");
    c
}

#[test]
fn a_mirror_verifies_like_its_vault_and_copies_incrementally() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let (v, now) = populated(tmp.path());
    let s = http(&v);
    let early = FolderStore::create(tmp.path().join("early"), &w.oa, FolderMode::Mirror).unwrap();
    let report = mirror(&s, &early, &opts()).unwrap();
    assert_eq!(report.statements, 1);
    assert_eq!(report.blobs, 1);
    assert_eq!(report.unclosed, 0);
    // A redaction after the mirror was taken: the next run copies the
    // statement and nothing else, and the mirror keeps the full record.
    redact_second(&s, now);
    let again = mirror(
        &s,
        &early,
        &MirrorOptions {
            records_after: report.records_after.clone(),
            blobs_after: report.blobs_after.clone(),
            page_size: 5,
        },
    )
    .unwrap();
    assert_eq!((again.statements, again.batches, again.blobs), (1, 0, 0));
    assert!(
        early
            .list_records("", 100)
            .unwrap()
            .records
            .iter()
            .all(|r| matches!(r, inkluse_client::store::Served::Record(_)))
    );
    let from_vault = read_all(&s, now);
    let from_mirror = read_all(&early, now);
    assert_eq!(from_vault.entries, from_mirror.entries);
    assert_eq!(
        from_mirror
            .entries
            .values()
            .filter(|(t, _)| t == "<redacted>")
            .count(),
        1,
        "the full record in the mirror still counts as redacted"
    );
    assert!(
        from_mirror
            .entries
            .values()
            .all(|(_, c)| *c == SealClass::Full)
    );

    // Applying redactions, after verifying them, turns the record into a tombstone.
    let (frames, _) = apply_redactions(&early).unwrap();
    assert_eq!(frames, 1);
    let page = early.list_records("", 100).unwrap();
    assert!(
        page.records
            .iter()
            .any(|r| matches!(r, inkluse_client::store::Served::Tombstone(_)))
    );
    assert_eq!(read_all(&early, now).entries, from_vault.entries);
}

#[test]
fn a_folder_moves_into_an_empty_vault() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let (v, now) = populated(tmp.path());
    redact_second(&http(&v), now);
    let folder = FolderStore::create(tmp.path().join("folder"), &w.oa, FolderMode::Mirror).unwrap();
    mirror(&http(&v), &folder, &opts()).unwrap();
    apply_redactions(&folder).unwrap();

    let target =
        MockVault::start(&tmp.path().join("target"), &w.oa, "t", Gate::Unauthorized).unwrap();
    let ts = http(&target);
    upload_archive(&folder, &ts).unwrap();
    assert_eq!(read_all(&ts, now).entries, read_all(&folder, now).entries);
    assert!(matches!(
        upload_archive(&folder, &ts),
        Err(Error::Vault { status: 409, .. })
    ));
}

fn status_config() -> StatusConfig {
    StatusConfig {
        owner_anchor: StatusConfig::anchor_from_text(
            &inkluse_core::text::encode(inkluse_core::text::TextKind::OwnerAnchor, &world().oa)
                .unwrap(),
        )
        .unwrap(),
        thresholds: THRESHOLDS,
        page_size: 2,
    }
}

fn health_of(r: &StatusReport, device: &inkluse_core::keys::DeviceId) -> Health {
    r.devices
        .iter()
        .find(|d| d.device == inkluse_core::text::hex_encode(device))
        .unwrap()
        .verdict
        .health
}

fn judged(device: Level, source: Level) -> Health {
    Health::Judged {
        device,
        source,
        seal: Level::Fresh,
        failed: false,
        behind_rotation: false,
    }
}

#[test]
fn keyless_status_judges_both_clocks_of_watched_devices() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    wr.set_source(T0 - HOUR, ImportResult::Ok).unwrap();
    // A run that found nothing: an open and its closing mark move the clock.
    wr.finish(RunEnd::Finished, T0).unwrap();
    let cfg = status_config();
    let memory = Memory::new(&w.oa);
    // No reader key anywhere: the anchor, the store and the memory.
    let at = |now: i64| status(&store, &cfg, &mut memory.clone(), now).unwrap();

    let r = at(T0 + HOUR);
    assert_eq!(health_of(&r, &w.a_id()), judged(Level::Fresh, Level::Fresh));
    // Device b never wrote: both its clocks run from its enrolment.
    assert_eq!(health_of(&r, &w.b_id()), judged(Level::Fresh, Level::Fresh));
    assert_eq!(r.outcome(), Outcome::Ok);
    assert_eq!(
        r.devices[0].verdict.class,
        SealClass::Ed25519,
        "an idle run closes with a mark"
    );
    // Thresholds from configuration: warning past 48 hours, alarm past 72.
    assert_eq!(
        health_of(&at(T0 + 48 * HOUR), &w.a_id()),
        judged(Level::Fresh, Level::Warning)
    );
    let r = at(T0 + 72 * HOUR + MIN);
    assert_eq!(health_of(&r, &w.a_id()), judged(Level::Alarm, Level::Alarm));
    assert_eq!(r.outcome(), Outcome::Stale);
    assert_eq!(health_of(&at(T0 - HOUR), &w.a_id()), Health::Unverified);

    wr.set_source(T0, ImportResult::Failed).unwrap();
    wr.start(T0 + MIN).unwrap();
    wr.finish(RunEnd::Finished, T0 + 2 * MIN).unwrap();
    let r = at(T0 + HOUR);
    assert!(matches!(
        health_of(&r, &w.a_id()),
        Health::Judged { failed: true, .. }
    ));
    assert_eq!(r.outcome(), Outcome::Failed);

    // Device b goes out of use: it is not judged, however old its clocks.
    let unwatched = w.directory_unwatched(2, &[w.b_id()], &w.d1);
    store.put_statement(&unwatched).unwrap();
    let r = at(T0 + 1000 * HOUR);
    assert_eq!(health_of(&r, &w.b_id()), Health::NotJudged);
}

/// Batches of `device`'s stream as `store` serves them, each ending at a
/// checkpoint.
fn batches(store: &dyn Store, device: &inkluse_core::keys::DeviceId) -> Vec<Vec<Served>> {
    let mut out: Vec<Vec<Served>> = vec![Vec::new()];
    for s in store.list_records("", 100_000).unwrap().records {
        if s.header().unwrap().device != *device {
            continue;
        }
        let end = s.header().unwrap().kind.is_checkpoint();
        out.last_mut().unwrap().push(s);
        if end {
            out.push(Vec::new());
        }
    }
    out.pop();
    out
}

#[test]
fn a_store_serving_less_than_the_memory_holds_is_an_alarm() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    let mut now = T0;
    for run in ["one", "two"] {
        wr.start(now).unwrap();
        write(&mut wr, run, 2, &mut now);
        now += MIN;
        wr.finish(RunEnd::Finished, now).unwrap();
    }
    store.put_statement(&w.d2).unwrap();
    let cfg = status_config();
    let mut memory = Memory::new(&w.oa);
    let honest = status(&store, &cfg, &mut memory, now).unwrap();
    assert_eq!(honest.alarms, vec![]);
    assert_eq!(memory.directory().unwrap().version, 2);
    let seal = memory.seal(&w.a_id()).unwrap();
    // The memory survives the process, as a file.
    let path = tmp.path().join("memory.json");
    memory.save(&path).unwrap();
    let mut memory = Memory::load(&path, &w.oa).unwrap();
    assert_eq!(memory.seal(&w.a_id()), Some(seal));

    // A store that shows device list version 1 again.
    let older = Wrap::new(&store);
    *older.directory_limit.lock().unwrap() = Box::new(|| Some(1));
    let r = status(&older, &cfg, &mut memory, now).unwrap();
    assert_eq!(
        r.alarms,
        vec![MemoryAlarm::DirectoryBelow {
            remembered: 2,
            served: 1
        }]
    );
    assert_eq!(r.outcome(), Outcome::Rollback);
    assert_eq!(
        memory.directory().unwrap().version,
        2,
        "the memory never sinks"
    );

    // A store whose copy of the stream ends at the first run's seal.
    let cut = FolderStore::create(tmp.path().join("cut"), &w.oa, FolderMode::Vault).unwrap();
    cut.put_statement(&w.d1).unwrap();
    cut.put_statement(&w.d2).unwrap();
    for b in batches(&store, &w.a_id()) {
        let last = b.last().unwrap().header().unwrap();
        cut.append_served(&w.a_id(), &b).unwrap();
        if last.kind == Kind::Seal {
            break;
        }
    }
    let r = status(&cut, &cfg, &mut memory, now).unwrap();
    assert!(
        matches!(
            r.alarms.as_slice(),
            [MemoryAlarm::StreamCut { served_seal: Some(s), .. }] if *s < [seal.generation, seal.epoch, seal.seq]
        ),
        "{:?}",
        r.alarms
    );
    assert_eq!(r.outcome(), Outcome::Rollback);
    assert_eq!(memory.seal(&w.a_id()), Some(seal));
}

#[test]
fn a_file_the_vault_stops_listing_is_an_alarm_unless_a_redaction_removed_it() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let (v, now) = populated(tmp.path());
    let s = http(&v);
    // A second file, from device b, so that one can be lost and one redacted.
    let sd = writer_dir(tmp.path(), "b");
    let mut wr = DeviceWriter::open(&sd, &s, &w.b, vec![w.rk1.clone()], config()).unwrap();
    wr.put_blob(&mut Cursor::new(vec![4u8; 7000]), &[]).unwrap();
    drop(wr);
    let ids: Vec<[u8; 16]> = s.blob_ids(2).unwrap().into_iter().collect();
    assert_eq!(ids.len(), 2);
    assert_eq!(
        ids.iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        v.store().blob_ids(1).unwrap(),
        "the folder lists by name what the vault lists by page"
    );

    let cfg = status_config();
    let path = tmp.path().join("memory.json");
    let mut memory = Memory::new(&w.oa);
    let r = status(&s, &cfg, &mut memory, now).unwrap();
    assert_eq!((r.blobs, r.alarms.clone()), (2, vec![]));
    memory.save(&path).unwrap();
    let mut memory = Memory::load(&path, &w.oa).unwrap();
    assert_eq!(memory.blob_count(), 2, "the memory survives the process");

    // A redaction that names one file: the vault deletes it, no alarm, and
    // the memory forgets it.
    redact_second_and(&s, now, vec![ids[0]]);
    assert_eq!(s.blob_ids(2).unwrap().len(), 1);
    let r = status(&s, &cfg, &mut memory, now).unwrap();
    assert_eq!((r.blobs, r.alarms.clone()), (1, vec![]));
    assert_eq!(memory.blob_count(), 1);

    // The other file is lost with no statement naming it.
    let hex = inkluse_core::text::hex_encode(&ids[1]);
    let file = std::fs::read_dir(tmp.path().join("vault").join("blobs").join(&hex[..2]))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().contains(&hex))
        .unwrap();
    std::fs::remove_file(file).unwrap();
    let r = status(&s, &cfg, &mut memory, now).unwrap();
    assert_eq!(
        r.alarms,
        vec![MemoryAlarm::BlobsGone {
            count: 1,
            blobs: vec![hex]
        }]
    );
    assert_eq!(r.outcome(), Outcome::Rollback);
    assert_eq!(memory.blob_count(), 1, "a lost file stays remembered");
}
