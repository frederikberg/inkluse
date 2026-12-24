//! The reader against a vault that lies: through the mock vault's HTTP API
//! where the fault is the vault's, against folder vaults where it is a
//! second history.

mod support;

use std::time::Duration;

use inkluse_client::Error;
use inkluse_client::clocks::SealClass;
use inkluse_client::mock::{Faults, Gate, MockVault};
use inkluse_client::reader::{Finding, Reader, ReaderConfig};
use inkluse_client::store::http::{HttpStore, StaticToken};
use inkluse_client::store::{Served, Store};
use inkluse_client::writer::DeviceWriter;
use inkluse_core::h2;
use inkluse_core::proto;
use inkluse_core::record::{HEADER_LEN, Position};
use inkluse_core::statement::seal_note;
use prost::Message;
use support::*;

const TOKEN: &str = "test-token";

fn vault(dir: &std::path::Path) -> MockVault {
    let v = MockVault::start(&dir.join("vault"), &world().oa, TOKEN, Gate::Unauthorized).unwrap();
    v.store().put_statement(&world().d1).unwrap();
    v
}

fn http(v: &MockVault, token: &str) -> HttpStore {
    HttpStore::new(
        &v.url(),
        world().oa,
        Box::new(StaticToken(token.into())),
        Duration::from_secs(30),
    )
}

/// Device a writes `batches` batches of three entries through the API.
fn written(dir: &std::path::Path, store: &dyn Store, batches: usize) -> i64 {
    let w = world();
    let sd = writer_dir(dir, "a");
    let mut wr = DeviceWriter::open(&sd, store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    let mut now = T0;
    for b in 0..batches {
        write(&mut wr, &format!("b{b}"), 3, &mut now);
    }
    now
}

fn has(report: &[Finding], f: impl Fn(&Finding) -> bool) -> bool {
    report.iter().any(f)
}

#[test]
fn a_sign_in_gate_is_reported_as_not_signed_in() {
    let tmp = tempfile::tempdir().unwrap();
    for gate in [Gate::Unauthorized, Gate::Redirect, Gate::LoginPage] {
        let v = MockVault::start(
            &tmp.path().join(format!("{gate:?}")),
            &world().oa,
            TOKEN,
            gate,
        )
        .unwrap();
        let s = http(&v, "wrong");
        for result in [
            s.list_statements("directory").map(|_| ()),
            s.list_records("", 10).map(|_| ()),
            s.get_statement("directory", "main", None).map(|_| ()),
        ] {
            assert!(
                matches!(result, Err(Error::NotSignedIn(_))),
                "{gate:?}: {result:?}"
            );
        }
    }
}

#[test]
fn reordered_and_replayed_records_verify_once() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let v = vault(tmp.path());
    let s = http(&v, TOKEN);
    let now = written(tmp.path(), &s, 3);
    v.set_faults(Faults {
        reverse_pages: true,
        ..Faults::default()
    });
    let mut reader = w.reader(vec![w.rk1.clone()], None);
    let mut c = Collect::default();
    let report = sync(&s, &mut reader, &mut c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(c.entries.len(), 9);

    reader.reset_cursor();
    let handed = c.handed;
    let report = sync(&s, &mut reader, &mut c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(
        c.handed, handed,
        "replayed records are not handed over again"
    );
}

#[test]
fn a_dropped_or_altered_record_stops_the_stream_there() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let v = vault(tmp.path());
    let s = http(&v, TOKEN);
    let now = written(tmp.path(), &s, 3);
    // Ingest order: open, three entries, mark; three entries, mark; …
    for faults in [
        Faults {
            drop_records: [6].into(),
            ..Faults::default()
        },
        Faults {
            tamper: vec![(6, HEADER_LEN + 40)],
            ..Faults::default()
        },
        Faults {
            tamper: vec![(8, 200)],
            ..Faults::default()
        },
    ] {
        v.set_faults(faults.clone());
        let mut reader = w.reader(vec![w.rk1.clone()], None);
        let mut c = Collect::default();
        let report = sync(&s, &mut reader, &mut c, now).unwrap();
        assert_eq!(c.texts(&w.a_id()), ["b0 0", "b0 1", "b0 2"], "{faults:?}");
        assert!(
            has(&report.findings, |f| matches!(f, Finding::Refused { .. })
                || matches!(f, Finding::Waiting { .. })),
            "{faults:?}: {:?}",
            report.findings
        );
        assert!(
            has(&report.findings, |f| matches!(
                f,
                Finding::HeadMismatch { .. }
            )),
            "the store's head is ahead of what verified: {:?}",
            report.findings
        );
    }
}

#[test]
fn a_vault_lying_about_its_head_is_reported() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let v = vault(tmp.path());
    let s = http(&v, TOKEN);
    let now = written(tmp.path(), &s, 2);
    let mut reader = w.reader(vec![w.rk1.clone()], None);
    let mut c = Collect::default();
    sync(&s, &mut reader, &mut c, now).unwrap();
    v.set_faults(Faults {
        lie_head: Some(None),
        ..Faults::default()
    });
    let report = sync(&s, &mut reader, &mut c, now).unwrap();
    assert!(has(&report.findings, |f| matches!(
        f,
        Finding::HeadMismatch { .. }
    )));
}

#[test]
fn a_withheld_or_rolled_back_directory_stops_the_sync() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let v = vault(tmp.path());
    v.store().put_statement(&w.d2).unwrap();
    let s = http(&v, TOKEN);
    let sd = writer_dir(tmp.path(), "a");
    let mut wr =
        DeviceWriter::open(&sd, &s, &w.a, vec![w.rk1.clone(), w.rk2.clone()], config()).unwrap();
    let mut now = T0;
    write(&mut wr, "g2", 3, &mut now);
    let mut reader = w.reader(vec![w.rk1.clone(), w.rk2.clone()], None);
    let mut c = Collect::default();
    assert_eq!(
        sync(&s, &mut reader, &mut c, now)
            .unwrap()
            .directory_version,
        2
    );
    let state = c.state.clone();

    // A reader that verified version 2 is shown version 1.
    v.set_faults(Faults {
        directory_upto: Some(1),
        ..Faults::default()
    });
    let mut r = w.reader(vec![w.rk1.clone()], state.as_deref());
    assert!(matches!(
        sync(&s, &mut r, &mut Collect::default(), now),
        Err(Error::Alarm(_))
    ));

    // A fresh reader shown version 1 meets a mark that pins version 2.
    let mut r = w.reader(vec![w.rk1.clone()], None);
    let err = sync(&s, &mut r, &mut Collect::default(), now);
    assert!(
        matches!(err, Err(Error::Alarm(ref m)) if m.contains("ollback")),
        "{err:?}"
    );

    // A listed version that is not served.
    v.set_faults(Faults {
        list_directory_extra: true,
        ..Faults::default()
    });
    let mut r = w.reader(vec![w.rk1.clone()], None);
    assert!(matches!(
        sync(&s, &mut r, &mut Collect::default(), now),
        Err(Error::Alarm(_))
    ));
}

fn redact(store: &dyn Store, position: Position, record: &[u8]) {
    let w = world();
    let note = proto::RedactionNote {
        identities: vec![vec![1u8; 64].into()],
        ..Default::default()
    }
    .encode_to_vec();
    let body = proto::Redaction {
        targets: vec![proto::RedactionTarget {
            device: w.a_id().to_vec().into(),
            r#gen: position.generation,
            epoch: position.epoch,
            seq: position.seq,
            body_hash: h2(&record[HEADER_LEN..]).to_vec().into(),
        }],
        blob_ids: Vec::new(),
        wall_time_ms: T0,
        note_gen: 1,
        sealed_note: seal_note(&w.rk1, &w.tenant, "1", &note).unwrap().into(),
    }
    .encode_to_vec();
    store
        .put_statement(&w.statement("redaction", "1", 1, body))
        .unwrap();
}

fn second_entry(store: &dyn Store) -> (Position, Vec<u8>) {
    let page = store.list_records("", 100).unwrap();
    match &page.records[2] {
        inkluse_client::store::Served::Record(r) => (
            inkluse_core::record::Header::parse(r).unwrap().position(),
            r.clone(),
        ),
        other => panic!("expected a record, got {other:?}"),
    }
}

#[test]
fn redactions_are_applied_first_and_a_withheld_one_is_noticed() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let v = vault(tmp.path());
    let s = http(&v, TOKEN);
    let now = written(tmp.path(), &s, 2);

    // A reader that read the entry before it was redacted.
    let mut early = w.reader(vec![w.rk1.clone()], None);
    let mut early_c = Collect::default();
    sync(&s, &mut early, &mut early_c, now).unwrap();
    let (pos, record) = second_entry(&s);
    redact(&s, pos, &record);

    let report = sync(&s, &mut early, &mut early_c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(early_c.entries[&(w.a_id(), pos)].0, "<redacted>");
    assert_eq!(early_c.redactions.len(), 1);
    assert!(
        early_c.redactions[0].note.is_some(),
        "the note opens with the read key"
    );

    // A fresh reader gets the tombstone, never the text.
    let mut c = Collect::default();
    let report = sync(&s, &mut w.reader(vec![w.rk1.clone()], None), &mut c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(c.entries[&(w.a_id(), pos)].0, "<redacted>");
    assert_eq!(c.entries.len(), 6);

    // The vault hides the statement but serves its tombstone.
    v.set_faults(Faults {
        redactions_from: Some(1),
        ..Faults::default()
    });
    let mut c = Collect::default();
    let report = sync(&s, &mut w.reader(vec![w.rk1.clone()], None), &mut c, now).unwrap();
    assert!(has(&report.findings, |f| matches!(
        f,
        Finding::Refused { .. }
    )));
    assert!(!c.entries.contains_key(&(w.a_id(), pos)));
    // And a reader that verified it is told it is gone.
    let report = sync(&s, &mut early, &mut early_c, now).unwrap();
    assert!(has(&report.findings, |f| matches!(
        f,
        Finding::RedactionWithheld { .. }
    )));
}

#[test]
fn two_signed_histories_fork_the_device() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let one = store_v1(&tmp.path().join("one"));
    let sd = writer_dir(tmp.path(), "a");
    let mut now = T0;
    {
        let mut wr = DeviceWriter::open(&sd, &one, &w.a, vec![w.rk1.clone()], config()).unwrap();
        write(&mut wr, "shared", 2, &mut now);
    }
    // A copy of the store and of the writer's state; then the histories part.
    copy_tree(&tmp.path().join("one"), &tmp.path().join("two"));
    let two = inkluse_client::store::folder::FolderStore::open(
        tmp.path().join("two").join("store"),
        inkluse_client::store::folder::FolderMode::Vault,
    )
    .unwrap();
    let clone = tmp.path().join("clone");
    copy_tree(&sd, &clone);
    {
        let mut wr = DeviceWriter::open(&clone, &two, &w.a, vec![w.rk1.clone()], config()).unwrap();
        write(&mut wr, "second", 2, &mut now);
    }
    {
        let mut wr = DeviceWriter::open(&sd, &one, &w.a, vec![w.rk1.clone()], config()).unwrap();
        write(&mut wr, "first", 2, &mut now);
    }
    let mut reader = w.reader(vec![w.rk1.clone()], None);
    let mut c = Collect::default();
    sync(&one, &mut reader, &mut c, now).unwrap();
    assert_eq!(c.entries.len(), 4);
    let report = sync(&two, &mut reader, &mut c, now).unwrap();
    assert!(
        has(&report.findings, |f| matches!(f, Finding::Forked { .. })),
        "{:?}",
        report.findings
    );
    assert_eq!(
        c.texts(&w.a_id()),
        ["shared 0", "shared 1"],
        "nothing after the fork counts"
    );
}

#[test]
fn a_revoked_stream_counts_only_up_to_its_seal() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let base = store_v1(&tmp.path().join("base"));
    let sd = writer_dir(tmp.path(), "b");
    let mut now = T0;
    let mut wr = DeviceWriter::open(&sd, &base, &w.b, vec![w.rk1.clone()], config()).unwrap();
    write(&mut wr, "kept", 2, &mut now);
    wr.finish(RunEnd::Finished, now + MIN).unwrap();
    let seal = base.stream_head(&w.b_id()).unwrap().unwrap();
    let seal_pos = seal.last_position().unwrap();
    let seal_rh = {
        let page = base.list_records("", 100).unwrap();
        page.records.last().unwrap().rh().unwrap()
    };
    now += 2 * MIN;
    write(&mut wr, "after the seal", 2, &mut now);
    drop(wr);

    let mut early = w.reader(vec![w.rk1.clone()], None);
    let mut early_c = Collect::default();
    sync(&base, &mut early, &mut early_c, now).unwrap();
    assert_eq!(early_c.entries.len(), 4);

    let revoked = w.directory(
        2,
        &[(1, true)],
        &[(w.b_id(), Revoked::At(seal_pos, seal_rh))],
        Some(&w.d1),
    );
    base.put_statement(&revoked).unwrap();

    // The reader that had applied everything retracts what follows the seal.
    let report = sync(&base, &mut early, &mut early_c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(early_c.texts(&w.b_id()), ["kept 0", "kept 1"]);
    // A fresh reader never applies it.
    let mut c = Collect::default();
    sync(&base, &mut w.reader(vec![w.rk1.clone()], None), &mut c, now).unwrap();
    assert_eq!(c.texts(&w.b_id()), ["kept 0", "kept 1"]);
    // The revoked writer stops.
    let mut wr = DeviceWriter::open(&sd, &base, &w.b, vec![w.rk1.clone()], config()).unwrap();
    assert!(matches!(wr.start(now + MIN), Err(Error::WriterStopped(_))));

    // Named with another rh, none of the stream counts.
    let other = store_v1(&tmp.path().join("other"));
    let mut wrong = seal_rh;
    wrong[0] ^= 1;
    let batches = base.list_records("", 100).unwrap().records;
    let wrong_dir = w.directory(
        2,
        &[(1, true)],
        &[(w.b_id(), Revoked::At(seal_pos, wrong))],
        Some(&w.d1),
    );
    // Copy b's records while it is still active, then revoke.
    let mut run = Vec::new();
    for s in batches {
        let kind = s.header().unwrap().kind;
        run.push(s);
        if kind.is_checkpoint() {
            other.append_served(&w.b_id(), &run).unwrap();
            run.clear();
        }
    }
    other.put_statement(&wrong_dir).unwrap();
    let mut c = Collect::default();
    let report = sync(
        &other,
        &mut w.reader(vec![w.rk1.clone()], None),
        &mut c,
        now,
    )
    .unwrap();
    assert_eq!(c.texts(&w.b_id()), Vec::<String>::new());
    assert!(has(&report.findings, |f| matches!(
        f,
        Finding::RevokedStreamCut { .. }
    )));
}

#[test]
fn a_floor_above_one_still_accepts_the_history_before_it() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let mut wr = DeviceWriter::open(
        &sd,
        &store,
        &w.a,
        vec![w.rk1.clone(), w.rk2.clone()],
        config(),
    )
    .unwrap();
    let mut now = T0;
    write(&mut wr, "under v1", 2, &mut now);
    store.put_statement(&w.d2).unwrap();
    now += MIN;
    wr.start(now).unwrap();
    write(&mut wr, "under v2", 2, &mut now);

    let mut reader = inkluse_client::reader::Reader::new(
        inkluse_client::reader::ReaderConfig {
            owner_anchor: w.oa,
            keys: vec![w.rk1.clone(), w.rk2.clone()],
            floor: Some(w.pin(&w.d2)),
            page_size: 7,
        },
        None,
    )
    .unwrap();
    let mut c = Collect::default();
    let report = sync(&store, &mut reader, &mut c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(
        c.texts(&w.a_id()),
        ["under v1 0", "under v1 1", "under v2 0", "under v2 1"]
    );
}

#[test]
fn entries_read_without_their_key_come_again_once_the_key_is_held() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let mut now = T0;
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    write(&mut wr, "one", 2, &mut now);
    drop(wr);
    store.put_statement(&w.d2).unwrap();
    let keys = vec![w.rk1.clone(), w.rk2.clone()];
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, keys.clone(), config()).unwrap();
    now += MIN;
    wr.start(now).unwrap();
    write(&mut wr, "two", 2, &mut now);
    wr.finish(RunEnd::Finished, now + MIN).unwrap();
    drop(wr);

    let mut c = Collect::default();
    sync(
        &store,
        &mut w.reader(vec![w.rk1.clone()], None),
        &mut c,
        now,
    )
    .unwrap();
    assert_eq!(
        c.texts(&w.a_id()),
        ["one 0", "one 1", "<no key>", "<no key>"]
    );
    let report = sync(
        &store,
        &mut w.reader(keys.clone(), c.state.as_deref()),
        &mut c,
        now,
    )
    .unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(c.texts(&w.a_id()), ["one 0", "one 1", "two 0", "two 1"]);
    // The stream ends in a seal: what comes again is class full as well.
    assert!(
        c.entries
            .values()
            .all(|(_, class)| *class == SealClass::Full)
    );
    let handed = c.handed;
    sync(&store, &mut w.reader(keys, c.state.as_deref()), &mut c, now).unwrap();
    assert_eq!(c.handed, handed, "nothing is handed over a third time");
}

#[test]
fn held_batches_of_a_revoked_device_served_again_are_no_fork() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let base = store_v1(&tmp.path().join("base"));
    let sd = writer_dir(tmp.path(), "b");
    let mut now = T0;
    let mut wr = DeviceWriter::open(&sd, &base, &w.b, vec![w.rk1.clone()], config()).unwrap();
    write(&mut wr, "first", 2, &mut now);
    write(&mut wr, "second", 2, &mut now);
    wr.finish(RunEnd::Finished, now + MIN).unwrap();
    drop(wr);
    let mut batches: Vec<Vec<Served>> = vec![Vec::new()];
    for s in base.list_records("", 100).unwrap().records {
        let end = s.header().unwrap().kind.is_checkpoint();
        batches.last_mut().unwrap().push(s);
        if end {
            batches.push(Vec::new());
        }
    }
    batches.pop();
    assert_eq!(batches.len(), 3);
    let seal = batches[2].last().unwrap();
    let revoked = w.directory(
        2,
        &[(1, true)],
        &[(
            w.b_id(),
            Revoked::At(seal.header().unwrap().position(), seal.rh().unwrap()),
        )],
        Some(&w.d1),
    );

    // A store that holds the first batch, then the second and the
    // revocation but not yet the seal it names: the second batch is held.
    let partial = store_v1(&tmp.path().join("partial"));
    partial.append_served(&w.b_id(), &batches[0]).unwrap();
    let mut c = Collect::default();
    let mut r = w.reader(vec![w.rk1.clone()], None);
    sync(&partial, &mut r, &mut c, now).unwrap();
    partial.append_served(&w.b_id(), &batches[1]).unwrap();
    partial.put_statement(&revoked).unwrap();
    sync(&partial, &mut r, &mut c, now).unwrap();
    assert_eq!(c.texts(&w.b_id()), ["first 0", "first 1"]);

    // Served again from the start, the held batch is a repeat.
    r.reset_cursor();
    let report = sync(&partial, &mut r, &mut c, now).unwrap();
    assert!(
        !has(&report.findings, |f| matches!(f, Finding::Forked { .. })),
        "{:?}",
        report.findings
    );
    // The store with the seal: everything up to it counts.
    base.put_statement(&revoked).unwrap();
    let report = sync(&base, &mut r, &mut c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(
        c.texts(&w.b_id()),
        ["first 0", "first 1", "second 0", "second 1"]
    );
}

#[test]
fn a_stop_after_the_last_page_keeps_what_it_did_not_verify() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    // Version 1 lists device a only; b is enrolled in version 2 and writes
    // under version 3.
    let gens = [(1, true)];
    let v1 = w.directory_of(&[w.a.key_set()], 1, &gens, &[], None);
    let v2 = w.directory_of(&w.devices(), 2, &gens, &[], Some(&v1));
    let v3 = w.directory_of(&w.devices(), 3, &gens, &[], Some(&v2));
    let store = inkluse_client::store::folder::FolderStore::create(
        tmp.path().join("store"),
        &w.oa,
        inkluse_client::store::folder::FolderMode::Vault,
    )
    .unwrap();
    for v in [&v1, &v2, &v3] {
        store.put_statement(v).unwrap();
    }
    let sd = writer_dir(tmp.path(), "b");
    let mut now = T0;
    let mut wr = DeviceWriter::open(&sd, &store, &w.b, vec![w.rk1.clone()], config()).unwrap();
    write(&mut wr, "late", 2, &mut now);
    drop(wr);

    let reader = |state: Option<&[u8]>| {
        Reader::new(
            ReaderConfig {
                owner_anchor: w.oa,
                keys: vec![w.rk1.clone()],
                floor: Some(w.pin(&v1)),
                page_size: 7,
            },
            state,
        )
        .unwrap()
    };
    // The store shows version 1 while the records are read, version 2 after
    // them, and withholds version 3, which b's checkpoints pin.
    let lying = Wrap::new(&store);
    let mut listings = 0;
    *lying.directory_limit.lock().unwrap() = Box::new(move || {
        listings += 1;
        Some(if listings == 1 { 1 } else { 2 })
    });
    let mut c = Collect::default();
    let stopped = sync(&lying, &mut reader(None), &mut c, now);
    assert!(matches!(stopped, Err(Error::Alarm(_))), "{stopped:?}");
    assert_eq!(c.texts(&w.b_id()), Vec::<String>::new());

    // Served honestly, the next sync applies b's records although the
    // cursor is past them.
    let report = sync(&store, &mut reader(c.state.as_deref()), &mut c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(c.texts(&w.b_id()), ["late 0", "late 1"]);
}

#[test]
fn a_device_left_out_is_not_asked_for_and_learns_from_its_own_writes() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let mut now = T0;
    // Device a's records fill whole pages before device b's come.
    let sa = writer_dir(tmp.path(), "a");
    let mut a = DeviceWriter::open(&sa, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    write(&mut a, "a", 30, &mut now);
    let sb = writer_dir(tmp.path(), "b");
    let mut b = DeviceWriter::open(&sb, &store, &w.b, vec![w.rk1.clone()], config()).unwrap();
    write(&mut b, "b", 4, &mut now);

    let mut reader = w.reader(vec![w.rk1.clone()], None);
    reader.leave_out(w.a_id());
    let mut c = Collect::default();
    let report = sync(&store, &mut reader, &mut c, now).unwrap();
    assert_eq!(c.texts(&w.b_id()).len(), 4, "past pages that held only a's");
    assert!(c.texts(&w.a_id()).is_empty());
    // What the reader was not handed shows: the store's head is ahead.
    assert!(
        report.findings.iter().any(|f| matches!(
            f,
            Finding::HeadMismatch { device, .. } if *device == inkluse_core::text::hex_encode(&w.a_id())
        )),
        "{:?}",
        report.findings
    );

    // A record that is not what the device signed is refused.
    let own = records_of(&store, &w.a_id());
    let mut forged = own.clone();
    let last = forged.len() - 1;
    let at = forged[last].len() - 1;
    forged[last][at] ^= 1;
    let mut fresh = Collect::default();
    let mut other = w.reader(vec![w.rk1.clone()], c.state.as_deref());
    assert!(matches!(
        other.apply_own(&store, &mut fresh, &w.a_id(), &forged),
        Err(Error::Protocol(_))
    ));

    reader.apply_own(&store, &mut c, &w.a_id(), &own).unwrap();
    assert_eq!(c.texts(&w.a_id()).len(), 30);
    let report = sync(&store, &mut reader, &mut c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    // Handed again, they are repeats.
    reader.apply_own(&store, &mut c, &w.a_id(), &own).unwrap();
    assert_eq!(c.texts(&w.a_id()).len(), 30);
}
