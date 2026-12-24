//! The writer against a folder vault: crash points, lost answers, a
//! cloned state, generations, the writer rule, and blobs resumed across
//! process deaths.

mod support;

use std::io::{Cursor, Read, Seek, SeekFrom};
use std::time::{Duration, Instant};

use inkluse_client::Error;
use inkluse_client::cancel::Cancel;
use inkluse_client::clocks::SealClass;
use inkluse_client::mock::{Faults, Gate, MockVault};
use inkluse_client::store::http::{HttpStore, IoTimeouts, StaticToken};
use inkluse_client::store::{BatchAnswer, Store};
use inkluse_client::writer::DeviceWriter;
use inkluse_core::proto::{self, ImportResult};
use inkluse_core::record::{Kind, Record};
use support::*;

#[test]
fn entries_come_back_verified_and_a_seal_raises_their_class() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let mut now = T0;
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    write(&mut wr, "one", 5, &mut now);

    let mut reader = w.reader(vec![w.rk1.clone()], None);
    let mut c = Collect::default();
    let report = sync(&store, &mut reader, &mut c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(
        c.texts(&w.a_id()),
        (0..5).map(|i| format!("one {i}")).collect::<Vec<_>>()
    );
    assert!(c.entries.values().all(|(_, cl)| *cl == SealClass::Ed25519));

    now += MIN;
    wr.finish(RunEnd::Finished, now).unwrap();
    let mut reader = w.reader(vec![w.rk1.clone()], c.state.as_deref());
    sync(&store, &mut reader, &mut c, now).unwrap();
    assert!(c.entries.values().all(|(_, cl)| *cl == SealClass::Full));
}

#[test]
fn a_crash_before_upload_ends_the_dangling_epoch_and_loses_nothing() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let mut now = T0;
    {
        let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
        write(&mut wr, "before", 2, &mut now);
        for i in 0..3 {
            now += MIN;
            wr.append(&entry(&format!("unmarked {i}")), now).unwrap();
        }
        // The process dies here: three entries in the outbox, none uploaded.
    }
    // A frame cut short by the crash.
    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .open(sd.join("outbox.seg"))
        .unwrap()
        .write_all(&[1, 0, 0, 9])
        .unwrap();

    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    now += MIN;
    wr.start(now).unwrap();
    write(&mut wr, "after", 2, &mut now);

    let mut reader = w.reader(vec![w.rk1.clone()], None);
    let mut c = Collect::default();
    let report = sync(&store, &mut reader, &mut c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(
        c.texts(&w.a_id()),
        [
            "before 0",
            "before 1",
            "unmarked 0",
            "unmarked 1",
            "unmarked 2",
            "after 0",
            "after 1"
        ]
    );
    // The dangling epoch ended in a final mark, the next one is new.
    let epochs: std::collections::BTreeSet<u32> = c.entries.keys().map(|(_, p)| p.epoch).collect();
    assert_eq!(epochs.len(), 2);
}

#[test]
fn a_lost_answer_is_resent_and_counts_once() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let inner = store_v1(tmp.path());
    let store = Wrap::new(&inner);
    let mut lose = 1;
    *store.on_append.lock().unwrap() = Box::new(move |a| {
        if lose > 0 {
            lose -= 1;
            return Err(Error::Transport("connection reset".into()));
        }
        Ok(a)
    });
    let sd = writer_dir(tmp.path(), "a");
    let mut now = T0;
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    for i in 0..3 {
        now += MIN;
        wr.append(&entry(&format!("e {i}")), now).unwrap();
    }
    now += MIN;
    assert!(matches!(wr.flush(now), Err(Error::Transport(_))));
    assert_eq!(
        wr.status().unacked,
        5,
        "the stored batch is not counted yet"
    );
    wr.upload().unwrap();
    assert_eq!(wr.status().unacked, 0);
    write(&mut wr, "more", 2, &mut now);

    let mut reader = w.reader(vec![w.rk1.clone()], None);
    let mut c = Collect::default();
    let report = sync(&inner, &mut reader, &mut c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(
        c.texts(&w.a_id()),
        ["e 0", "e 1", "e 2", "more 0", "more 1"]
    );
}

#[test]
fn a_cloned_state_that_wrote_other_bytes_stops_with_an_alarm() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let mut now = T0;
    {
        let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
        write(&mut wr, "shared", 2, &mut now);
    }
    let clone = tmp.path().join("clone");
    copy_tree(&sd, &clone);

    let mut original =
        DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    let mut copy = DeviceWriter::open(&clone, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    let t = now + MIN;
    original.append(&entry("from the original"), t).unwrap();
    original.flush(t + MIN).unwrap();
    copy.append(&entry("from the clone"), t).unwrap();
    match copy.flush(t + MIN) {
        Err(Error::ForeignHead(h)) => assert_eq!(h.next_seq, 6),
        other => panic!("expected the alarm, got {other:?}"),
    }
}

#[test]
fn a_store_that_claims_a_head_outside_the_history_is_not_believed() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let inner = store_v1(tmp.path());
    let store = Wrap::new(&inner);
    let sd = writer_dir(tmp.path(), "a");
    let mut now = T0;
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    write(&mut wr, "honest", 2, &mut now);
    // From now on the store answers "stored" with a head it made up.
    *store.on_append.lock().unwrap() = Box::new(|a| {
        Ok(match a {
            BatchAnswer::Stored(Some(mut h)) | BatchAnswer::Refused(Some(mut h)) => {
                h.t[0] ^= 1;
                BatchAnswer::Stored(Some(h))
            }
            other => other,
        })
    });
    now += MIN;
    wr.append(&entry("x"), now).unwrap();
    assert!(matches!(wr.flush(now + MIN), Err(Error::ForeignHead(_))));
    // A refusal naming a head behind the confirmed one is resent once, then refused.
    *store.on_append.lock().unwrap() = Box::new(|_| Ok(BatchAnswer::Refused(None)));
    assert!(wr.upload().is_err());
}

#[test]
fn without_the_active_generations_key_one_failed_seal_then_nothing() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let mut now = T0;
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    write(&mut wr, "g1", 2, &mut now);
    store.put_statement(&w.d2).unwrap();
    drop(wr);

    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    now += MIN;
    assert!(matches!(
        wr.start(now),
        Err(Error::NoKeyForGeneration { generation: 2 })
    ));
    let last = records_of(&store, &w.a_id()).pop().unwrap();
    let rec = Record::parse(&last).unwrap();
    assert_eq!(rec.header.kind, Kind::Seal);
    let m = rec.checkpoint_msg().unwrap();
    assert!(m.is_final);
    assert_eq!(m.raw.last_import, ImportResult::Failed as i32);

    let count = records_of(&store, &w.a_id()).len();
    drop(wr);
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    assert!(wr.start(now + MIN).is_err());
    assert!(
        wr.append(&entry("must not be written"), now + 2 * MIN)
            .is_err()
    );
    assert_eq!(
        records_of(&store, &w.a_id()).len(),
        count,
        "nothing after the one seal"
    );

    // With the key, it closes nothing more and opens generation 2.
    drop(wr);
    let mut wr = DeviceWriter::open(
        &sd,
        &store,
        &w.a,
        vec![w.rk1.clone(), w.rk2.clone()],
        config(),
    )
    .unwrap();
    write(&mut wr, "g2", 1, &mut now);
    let mut reader = w.reader(vec![w.rk1.clone(), w.rk2.clone()], None);
    let mut c = Collect::default();
    let report = sync(&store, &mut reader, &mut c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(c.texts(&w.a_id()), ["g1 0", "g1 1", "g2 0"]);
    assert_eq!(c.entries.keys().last().unwrap().1.generation, 2);
}

/// The kind of each epoch's checkpoints, `(kind, final)`, in order.
fn checkpoints(records: &[Vec<u8>]) -> Vec<Vec<(Kind, bool)>> {
    let mut out: Vec<Vec<(Kind, bool)>> = Vec::new();
    for r in records {
        let rec = Record::parse(r).unwrap();
        match rec.header.kind {
            Kind::Open => out.push(Vec::new()),
            Kind::Entry => {}
            k => out
                .last_mut()
                .unwrap()
                .push((k, rec.checkpoint_msg().unwrap().is_final)),
        }
    }
    out
}

#[test]
fn runs_close_by_the_writer_rule_and_never_by_the_clock() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let open = || DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    let mut now = T0;
    let add = |wr: &mut DeviceWriter<'_>, text: &str, now: &mut i64| {
        *now += MIN;
        wr.append(&entry(text), *now).unwrap();
    };
    let mut wr = open();
    // A run that finishes over new entries closes with a seal.
    wr.start(now).unwrap();
    add(&mut wr, "one", &mut now);
    wr.finish(RunEnd::Finished, now + MIN).unwrap();
    // A cancelled run closes with a mark and leaves its entries unsealed,
    // and so does one cancelled before it wrote anything.
    now += HOUR;
    wr.start(now).unwrap();
    add(&mut wr, "two", &mut now);
    wr.finish(RunEnd::Cancelled, now + MIN).unwrap();
    now += HOUR;
    wr.start(now).unwrap();
    wr.finish(RunEnd::Cancelled, now + MIN).unwrap();
    assert!(wr.status().unsealed);
    drop(wr);
    // A later process still knows: its run's first checkpoint is a seal.
    let mut wr = open();
    assert!(wr.status().unsealed, "recomputed from what the outbox kept");
    now += HOUR;
    wr.start(now).unwrap();
    add(&mut wr, "three", &mut now);
    wr.flush(now + MIN).unwrap();
    add(&mut wr, "four", &mut now);
    wr.finish(RunEnd::Finished, now + MIN).unwrap();
    // A run that finds nothing new: an open and a closing mark, days later.
    now += 72 * HOUR;
    wr.finish(RunEnd::Finished, now).unwrap();
    // A process that dies mid-run: the next one ends the dangling epoch with
    // a mark, and its own run seals what stands unsealed.
    now += HOUR;
    wr.start(now).unwrap();
    add(&mut wr, "five", &mut now);
    wr.flush(now + MIN).unwrap();
    drop(wr);
    let mut wr = open();
    now += HOUR;
    wr.start(now).unwrap();
    wr.finish(RunEnd::Finished, now + MIN).unwrap();

    let records = records_of(&store, &w.a_id());
    use Kind::{Mark, Seal};
    assert_eq!(
        checkpoints(&records),
        [
            vec![(Seal, true)],
            vec![(Mark, true)],
            vec![(Mark, true)],
            vec![(Seal, false), (Seal, true)],
            vec![(Mark, true)],
            vec![(Mark, false), (Mark, true)],
            vec![(Seal, true)],
        ]
    );
    let ends = [
        RunEnd::Finished,
        RunEnd::Cancelled,
        RunEnd::Cancelled,
        RunEnd::Finished,
        RunEnd::Finished,
        RunEnd::Cancelled,
        RunEnd::Finished,
    ];
    let unsealed = check_runs(&records, &ends.map(Some));
    assert!(!unsealed);
}

#[test]
fn an_epoch_at_its_limit_closes_by_the_writer_rule() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    wr.start(T0).unwrap();
    wr.append(&entry("before the hour"), T0 + MIN).unwrap();
    // An hour after the open the epoch takes nothing but its final checkpoint.
    wr.append(&entry("after the hour"), T0 + HOUR + MIN)
        .unwrap();
    wr.finish(RunEnd::Finished, T0 + HOUR + 2 * MIN).unwrap();
    let records = records_of(&store, &w.a_id());
    assert_eq!(
        checkpoints(&records),
        [vec![(Kind::Seal, true)], vec![(Kind::Seal, true)]]
    );
    assert!(!check_runs(
        &records,
        &[Some(RunEnd::Finished), Some(RunEnd::Finished)]
    ));
}

/// A file of `n` chunks and a few bytes.
fn file_of(chunks: usize) -> Vec<u8> {
    (0..(chunks << 20) + 5).map(|i| (i % 253) as u8).collect()
}

#[test]
fn a_blob_resumes_after_the_process_died() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let inner = store_v1(tmp.path());
    let store = Wrap::new(&inner);
    let puts = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = puts.clone();
    *store.on_chunk.lock().unwrap() = Box::new(move |i| {
        let mut p = seen.lock().unwrap();
        p.push(i);
        if p.len() == 3 {
            return Err(Error::Transport("the uplink went away".into()));
        }
        Ok(())
    });
    let sd = writer_dir(tmp.path(), "a");
    let file = file_of(3);
    let pending = {
        let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
        let r = wr.put_blob(&mut Cursor::new(file.clone()), b"signal hash");
        assert!(matches!(r, Err(Error::Transport(_))), "{r:?}");
        wr.pending_blob().unwrap()
        // The process dies here.
    };
    assert_eq!((pending.next_chunk, pending.chunk_count), (2, 4));
    assert_eq!(pending.source_hash, b"signal hash");

    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    assert_eq!(wr.pending_blob(), Some(pending.clone()));
    let r = wr
        .put_blob(&mut Cursor::new(file.clone()), b"signal hash")
        .unwrap();
    assert_eq!(*r.id(), pending.id, "the same upload, continued");
    // Chunks 0 and 1 went once; chunk 1 again to learn the upload is still
    // there, then the rest.
    assert_eq!(*puts.lock().unwrap(), [0, 1, 2, 1, 2, 3]);
    // Completed, and kept until the entry naming it is written.
    assert_eq!(
        wr.pending_blob().map(|p| (p.id, p.next_chunk)),
        Some((pending.id, 4))
    );
    let mut out = Vec::new();
    inkluse_client::blobs::read_blob(&inner, &r, &mut out).unwrap();
    assert_eq!(out, file);
}

#[test]
fn an_upload_the_vault_dropped_starts_again_under_a_new_id_and_secret() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let inner = store_v1(tmp.path());
    let store = Wrap::new(&inner);
    let mut fail_once = true;
    *store.on_chunk.lock().unwrap() = Box::new(move |i| {
        if i == 2 && std::mem::take(&mut fail_once) {
            return Err(Error::Transport("the uplink went away".into()));
        }
        Ok(())
    });
    let sd = writer_dir(tmp.path(), "a");
    let file = file_of(3);
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    assert!(wr.put_blob(&mut Cursor::new(file.clone()), &[]).is_err());
    let pending = wr.pending_blob().unwrap();
    // The vault deletes an upload left unfinished for its expiry.
    std::fs::remove_dir_all(inner.root().join("incoming").join(format!(
        "{}.chunks",
        inkluse_core::text::hex_encode(&pending.id)
    )))
    .unwrap();
    let r = wr.put_blob(&mut Cursor::new(file.clone()), &[]).unwrap();
    assert_ne!(*r.id(), pending.id);
    let mut out = Vec::new();
    inkluse_client::blobs::read_blob(&inner, &r, &mut out).unwrap();
    assert_eq!(out, file);
}

#[test]
fn a_blob_secret_rests_only_sealed_under_the_local_key() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let inner = store_v1(tmp.path());
    let store = Wrap::new(&inner);
    *store.on_chunk.lock().unwrap() = Box::new(|i| {
        if i == 1 {
            Err(Error::Transport("gone".into()))
        } else {
            Ok(())
        }
    });
    let sd = writer_dir(tmp.path(), "a");
    let file = file_of(1);
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    assert!(wr.put_blob(&mut Cursor::new(file.clone()), &[]).is_err());
    drop(wr);
    let at_rest = std::fs::read(sd.join("writer.json")).unwrap();
    let copy = tmp.path().join("copy");
    copy_tree(&sd, &copy);
    *store.on_chunk.lock().unwrap() = Box::new(|_| Ok(()));

    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    let pending = wr.pending_blob().unwrap();
    let r = wr.put_blob(&mut Cursor::new(file.clone()), &[]).unwrap();
    assert_eq!(*r.id(), pending.id);
    let bs = r.secret().as_bytes();
    let text = String::from_utf8_lossy(&at_rest);
    assert!(!at_rest.windows(64).any(|x| x == bs));
    assert!(!text.contains(&inkluse_core::text::hex_encode(bs)));
    assert!(!text.contains(&inkluse_core::text::b64url_encode(bs)));

    // A writer without that generation's key cannot open it: it starts over.
    let mut other = DeviceWriter::open(&copy, &store, &w.a, vec![w.rk2.clone()], config()).unwrap();
    assert_eq!(other.pending_blob().map(|p| p.id), Some(pending.id));
    let r = other.put_blob(&mut Cursor::new(file), &[]).unwrap();
    assert_ne!(*r.id(), pending.id);
}

/// Serves other bytes in `fault` on its second full read only: a read
/// fault during the sealing pass of an upload.
struct FaultyOnce {
    reads: usize,
    fault: std::ops::Range<u64>,
    inner: Cursor<Vec<u8>>,
}

impl Read for FaultyOnce {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let at = self.inner.position();
        let n = self.inner.read(buf)?;
        if self.reads == 2 {
            for (i, b) in buf[..n].iter_mut().enumerate() {
                if self.fault.contains(&(at + i as u64)) {
                    *b ^= 0xff;
                }
            }
        }
        Ok(n)
    }
}

impl Seek for FaultyOnce {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        if pos == SeekFrom::Start(0) && self.inner.position() > 0 {
            self.reads += 1;
        }
        self.inner.seek(pos)
    }
}

/// A chunk sealed from bytes a read fault changed is at the vault when the
/// run ends; the next run seals it from the right bytes under the same key
/// and nonce, and so sends neither it nor anything after it, and starts the
/// file over under a new id and secret. An unfinished upload an earlier
/// version left, which kept no hashes of what it sent, starts over too.
#[test]
fn a_resumed_upload_never_sends_two_plaintexts_under_one_chunk_key() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let inner = store_v1(tmp.path());
    let store = Wrap::new(&inner);
    // The run ends before chunk 2 goes out.
    *store.on_chunk.lock().unwrap() = Box::new(|i| {
        if i == 2 {
            Err(Error::Transport("the run ended".into()))
        } else {
            Ok(())
        }
    });
    let sd = writer_dir(tmp.path(), "a");
    let file = file_of(3);
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    let mut faulty = FaultyOnce {
        reads: 0,
        fault: (1 << 20) + 10..(1 << 20) + 20,
        inner: Cursor::new(file.clone()),
    };
    assert!(wr.put_blob(&mut faulty, &[]).is_err());
    let pending = wr.pending_blob().unwrap();
    assert_eq!(pending.next_chunk, 2);
    drop(wr);
    let earlier = tmp.path().join("earlier");
    copy_tree(&sd, &earlier);
    *store.on_chunk.lock().unwrap() = Box::new(|_| Ok(()));

    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    let r = wr.put_blob(&mut Cursor::new(file.clone()), &[]).unwrap();
    assert_ne!(*r.id(), pending.id, "started over");
    let mut out = Vec::new();
    inkluse_client::blobs::read_blob(&inner, &r, &mut out).unwrap();
    assert_eq!(out, file);

    // The same progress without the hashes of what it sent.
    let state = earlier.join("writer.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
    v["blob"].as_object_mut().unwrap().remove("sent");
    std::fs::write(&state, v.to_string()).unwrap();
    let mut wr = DeviceWriter::open(&earlier, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    assert_eq!(wr.pending_blob().map(|p| p.id), Some(pending.id));
    let again = wr.put_blob(&mut Cursor::new(file), &[]).unwrap();
    assert_ne!(*again.id(), pending.id);
}

/// Serves one content on the first full read and another after.
struct Changing {
    reads: usize,
    inner: Cursor<Vec<u8>>,
}

impl Read for Changing {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        // The first rewind comes after measuring the size; the second pass
        // reads other bytes.
        if self.reads > 1 {
            for b in &mut buf[..n] {
                *b ^= 0xff;
            }
        }
        Ok(n)
    }
}

impl Seek for Changing {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        if pos == SeekFrom::Start(0) && self.inner.position() > 0 {
            self.reads += 1;
        }
        self.inner.seek(pos)
    }
}

#[test]
fn a_blob_is_complete_before_its_entry_and_reads_back_checked() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    let file: Vec<u8> = (0..(1 << 20) + 5).map(|i| (i % 251) as u8).collect();
    let r = wr.put_blob(&mut Cursor::new(file.clone()), &[]).unwrap();
    assert_eq!(r.chunk_count(), 2);
    assert_eq!(store.list_blobs("", 10).unwrap().blobs.len(), 1);
    let mut out = Vec::new();
    inkluse_client::blobs::read_blob(&store, &r, &mut out).unwrap();
    assert_eq!(out, file);

    let mut changing = Changing {
        reads: 0,
        inner: Cursor::new(vec![5u8; 3000]),
    };
    assert!(wr.put_blob(&mut changing, &[]).is_err());
    assert_eq!(
        store.list_blobs("", 10).unwrap().blobs.len(),
        1,
        "a file that changed between the reads is never completed"
    );
    let entry = proto::Entry {
        kind: Some(proto::entry::Kind::Media(proto::Media {
            blob: Some(r.to_proto()),
            ..Default::default()
        })),
    };
    use prost::Message;
    wr.append(&entry.encode_to_vec(), T0).unwrap();
    wr.flush(T0 + MIN).unwrap();
}

#[test]
fn a_blob_completed_before_the_process_died_is_not_uploaded_again() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let inner = store_v1(tmp.path());
    let store = Wrap::new(&inner);
    let puts = std::sync::Arc::new(std::sync::Mutex::new(0));
    let seen = puts.clone();
    *store.on_chunk.lock().unwrap() = Box::new(move |_| {
        *seen.lock().unwrap() += 1;
        Ok(())
    });
    let sd = writer_dir(tmp.path(), "a");
    let file = file_of(1);
    let first = {
        let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
        wr.put_blob(&mut Cursor::new(file.clone()), b"signal hash")
            .unwrap()
        // The process dies here, before the entry naming the blob.
    };
    let chunks = *puts.lock().unwrap();

    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    assert_eq!(
        wr.pending_blob().map(|p| p.source_hash),
        Some(b"signal hash".to_vec())
    );
    let again = wr
        .put_blob(&mut Cursor::new(file.clone()), b"signal hash")
        .unwrap();
    assert_eq!(again.to_proto(), first.to_proto(), "the same blob");
    assert_eq!(*puts.lock().unwrap(), chunks, "no chunk sent again");
    assert_eq!(inner.list_blobs("", 10).unwrap().blobs.len(), 1);

    // Another entry leaves it kept; the entry naming it ends that.
    use prost::Message;
    wr.append(&entry("text"), T0).unwrap();
    assert!(wr.pending_blob().is_some());
    let media = proto::Entry {
        kind: Some(proto::entry::Kind::Media(proto::Media {
            blob: Some(again.to_proto()),
            ..Default::default()
        })),
    };
    wr.append(&media.encode_to_vec(), T0 + MIN).unwrap();
    assert_eq!(wr.pending_blob(), None);
    drop(wr);
    let wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    assert_eq!(wr.pending_blob(), None);
}

#[test]
fn a_damaged_device_secret_is_an_error_where_a_seal_is_due() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let mut now = T0;
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    write(&mut wr, "g1", 2, &mut now);
    store.put_statement(&w.d2).unwrap();
    drop(wr);

    // The secret's SLH-DSA half no longer matches its public root; the
    // generation change must seal generation 1.
    let mut b = w.a.to_secret_bytes();
    b[32] ^= 1;
    let damaged = inkluse_core::sig::Signer::from_secret_bytes(&b).unwrap();
    let mut wr = DeviceWriter::open(
        &sd,
        &store,
        &damaged,
        vec![w.rk1.clone(), w.rk2.clone()],
        config(),
    )
    .unwrap();
    now += MIN;
    let started = wr.start(now);
    assert!(matches!(started, Err(Error::Format(_))), "{started:?}");
}

/// A vault that takes a chunk upload's head and then never reads it.
fn stalling(dir: &std::path::Path) -> MockVault {
    let v = MockVault::start(dir, &world().oa, "t", Gate::Unauthorized).unwrap();
    v.store().put_statement(&world().d1).unwrap();
    v.set_faults(Faults {
        stall_chunks: true,
        ..Faults::default()
    });
    v
}

/// What a run with a budget configures; the overall timeout is far longer.
const BUDGET_IO: IoTimeouts = IoTimeouts {
    connect: Duration::from_secs(5),
    send: Duration::from_secs(5),
    receive: Duration::from_secs(5),
    deadline: None,
};

#[test]
fn cancel_returns_from_a_stalled_chunk_within_the_configured_seconds() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let v = stalling(&tmp.path().join("vault"));
    let cancel = Cancel::new();
    let store = HttpStore::new(
        &v.url(),
        w.oa,
        Box::new(StaticToken("t".into())),
        Duration::from_secs(300),
    )
    .with_cancel(&cancel);
    store.set_io_timeouts(Some(BUDGET_IO));
    let sd = writer_dir(tmp.path(), "a");
    let file = vec![7u8; 300_000];
    std::thread::scope(|scope| {
        let run = scope.spawn(|| {
            let mut wr =
                DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
            wr.set_cancel(&cancel);
            let r = wr.put_blob(&mut Cursor::new(file.clone()), &[]);
            (r, wr.pending_blob())
        });
        // Cancel once the chunk is on its way and the vault holds it.
        let deadline = Instant::now() + Duration::from_secs(120);
        while v.stalled().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(v.stalled().len(), 1, "the chunk reached the vault");
        let at = Instant::now();
        cancel.cancel();
        let (r, pending) = run.join().unwrap();
        assert!(
            at.elapsed() < Duration::from_secs(2),
            "returned after {:?}",
            at.elapsed()
        );
        assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
        assert_eq!(
            pending.map(|p| p.next_chunk),
            Some(0),
            "kept for the next run"
        );
    });
    // Every later request of the cancelled store fails at once.
    let at = Instant::now();
    assert!(matches!(
        store.stream_head(&w.a_id()),
        Err(Error::Cancelled)
    ));
    assert!(at.elapsed() < Duration::from_secs(1));
}

#[test]
fn with_a_budget_a_stalled_chunk_times_out() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let v = stalling(&tmp.path().join("vault"));
    let store = HttpStore::new(
        &v.url(),
        w.oa,
        Box::new(StaticToken("t".into())),
        Duration::from_secs(300),
    );
    store.set_io_timeouts(Some(IoTimeouts {
        connect: Duration::from_secs(1),
        send: Duration::from_secs(1),
        receive: Duration::from_secs(1),
        deadline: None,
    }));
    let sd = writer_dir(tmp.path(), "a");
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    let r = wr.put_blob(&mut Cursor::new(vec![7u8; 300_000]), &[]);
    assert!(matches!(r, Err(Error::Transport(_))), "{r:?}");
    let held = v.stalled();
    assert_eq!(held.len(), 1, "the chunk reached the vault");
    assert!(
        held[0].elapsed() < Duration::from_secs(4),
        "after {:?}",
        held[0].elapsed()
    );
}

#[test]
fn an_admin_uploads_a_blob_for_the_device_it_names() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let v = MockVault::start(&tmp.path().join("vault"), &w.oa, "t", Gate::Unauthorized).unwrap();
    v.store().put_statement(&w.d1).unwrap();
    let store = HttpStore::new(
        &v.url(),
        w.oa,
        Box::new(StaticToken("t".into())),
        Duration::from_secs(300),
    );
    let sd = writer_dir(tmp.path(), "a");
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    let file: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
    let r = wr.put_blob(&mut Cursor::new(file), &[]).unwrap();
    let blobs = v.store().list_blobs("", 10).unwrap().blobs;
    assert_eq!(blobs.len(), 1);
    assert_eq!(&blobs[0].id, r.id());

    // Without the device, the admin's new blob is refused.
    let answer = ureq::put(format!(
        "{}/api/v1/tenants/{}/blobs/{}/chunks/0",
        v.url(),
        inkluse_core::text::hex_encode(&w.oa),
        "00".repeat(16)
    ))
    .header("Authorization", "Bearer t")
    .config()
    .http_status_as_error(false)
    .build()
    .send(&[0u8; 100][..])
    .unwrap();
    assert_eq!(answer.status(), 400);
}

#[test]
fn a_cancelled_run_keeps_its_closing_mark_for_the_next_run() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let cancel = Cancel::new();
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    wr.set_cancel(&cancel);
    wr.start(T0).unwrap();
    wr.append(&entry("one"), T0 + MIN).unwrap();
    cancel.cancel();
    wr.finish(RunEnd::Cancelled, T0 + 2 * MIN).unwrap();
    assert_eq!(wr.status().unacked, 3, "open, entry and closing mark wait");
    assert!(records_of(&store, &w.a_id()).is_empty());
    drop(wr);
    // The next run sends them first, and seals them.
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    wr.start(T0 + HOUR).unwrap();
    wr.finish(RunEnd::Finished, T0 + HOUR + MIN).unwrap();
    let records = records_of(&store, &w.a_id());
    assert_eq!(
        checkpoints(&records),
        [vec![(Kind::Mark, true)], vec![(Kind::Seal, true)]]
    );
    check_runs(&records, &[Some(RunEnd::Cancelled), Some(RunEnd::Finished)]);
}

#[test]
fn what_the_vault_stored_stays_in_the_outbox_until_the_index_learned_it() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let mut now = T0;
    let stored = {
        let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
        wr.keep_until_learned().unwrap();
        assert!(wr.unlearned().is_empty());
        write(&mut wr, "one", 3, &mut now);
        now += MIN;
        wr.finish(RunEnd::Finished, now).unwrap();
        wr.unlearned().to_vec()
        // The process ends before its index learned them.
    };
    assert_eq!(stored, records_of(&store, &w.a_id()));

    // Later runs keep them, however often the outbox is trimmed.
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    wr.keep_until_learned().unwrap();
    assert_eq!(wr.unlearned(), stored.as_slice());
    for run in 0..3 {
        now += MIN;
        wr.start(now).unwrap();
        write(&mut wr, &format!("run {run}"), 2, &mut now);
        now += MIN;
        wr.finish(RunEnd::Finished, now).unwrap();
    }
    assert_eq!(wr.unlearned(), records_of(&store, &w.a_id()).as_slice());

    // A reader learns them as the store would serve them, without asking.
    let mut reader = w.reader(vec![w.rk1.clone()], None);
    reader.leave_out(w.a_id());
    let mut c = Collect::default();
    let n = wr.unlearned().len();
    reader
        .apply_own(&store, &mut c, &w.a_id(), wr.unlearned())
        .unwrap();
    wr.learned(n).unwrap();
    assert!(wr.unlearned().is_empty());
    assert_eq!(c.texts(&w.a_id()).len(), 3 + 3 * 2);
    assert!(c.entries.values().all(|(_, cl)| *cl == SealClass::Full));
    let report = sync(&store, &mut reader, &mut c, now).unwrap();
    assert_eq!(report.findings, vec![]);
    drop(wr);
    let wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    assert!(wr.unlearned().is_empty(), "learned stays learned");
}

#[test]
fn without_keeping_nothing_waits_to_be_learned() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let store = store_v1(tmp.path());
    let sd = writer_dir(tmp.path(), "a");
    let mut now = T0;
    let mut wr = DeviceWriter::open(&sd, &store, &w.a, vec![w.rk1.clone()], config()).unwrap();
    write(&mut wr, "one", 3, &mut now);
    assert!(wr.unlearned().is_empty());
    // Kept from now on: what was stored before counts as learned.
    wr.keep_until_learned().unwrap();
    assert!(wr.unlearned().is_empty());
    write(&mut wr, "two", 2, &mut now);
    assert!(!wr.unlearned().is_empty());
    assert!(wr.learned(wr.unlearned().len() + 1).is_err());
}
