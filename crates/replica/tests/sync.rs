//! Syncing the synthetic archive into a replica, from a folder and through
//! the mock vault's HTTP API, honest and lying.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use inkluse_client::Error;
use inkluse_client::clocks::Thresholds;
use inkluse_client::mirror::upload_archive;
use inkluse_client::mock::{Faults, Gate, MockVault};
use inkluse_client::read_key::ReadKey;
use inkluse_client::reader::{Consumer, ConsumerError, VerifiedEntry, VerifiedRedaction};
use inkluse_client::store::BatchAnswer;
use inkluse_client::store::Store;
use inkluse_client::store::folder::{FolderMode, FolderStore};
use inkluse_client::store::http::{HttpStore, StaticToken};
use inkluse_core::keys::DeviceId;
use inkluse_core::record;
use inkluse_core::statement::DIRECTORY;
use inkluse_fixtures::{Fixture, Params, T0_MS, generate, message_text};
use inkluse_replica::sync::{Feed, Options, STATE_KEY, Synced, reader, sync};
use inkluse_replica::{Filter, Replica, Seatbelts, salt_path};
use rusqlite::Connection;
use rusqlite::types::ValueRef;

const THRESHOLDS: Thresholds = Thresholds {
    warning_ms: 48 * 3_600_000,
    alarm_ms: 72 * 3_600_000,
    seal_warning_ms: 240 * 3_600_000,
    seal_alarm_ms: 336 * 3_600_000,
    skew_ms: 300_000,
};
const PAGE: u32 = 50;
const TOKEN: &str = "sync-test";

/// One archive for every test of this file; tests only read it.
fn fixture() -> &'static Fixture {
    static F: OnceLock<(tempfile::TempDir, Fixture)> = OnceLock::new();
    &F.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let f = generate(
            dir.path(),
            &Params {
                seed: [7; 32],
                entries: 120,
                blobs: 4,
            },
        )
        .unwrap();
        (dir, f)
    })
    .1
}

fn bundle() -> ReadKey {
    ReadKey::from_text(&fixture().read_key).unwrap()
}

fn folder() -> FolderStore {
    FolderStore::open(&fixture().archive, FolderMode::Vault).unwrap()
}

/// A mock vault holding the archive, imported through its API.
fn vault(dir: &Path) -> (MockVault, HttpStore) {
    let f = fixture();
    let v = MockVault::start(
        &dir.join("vault"),
        &f.owner_anchor,
        TOKEN,
        Gate::Unauthorized,
    )
    .unwrap();
    let http = HttpStore::new(
        &v.url(),
        f.owner_anchor,
        Box::new(StaticToken(TOKEN.into())),
        // The mock verifies an imported archive in full; slow on a loaded machine.
        Duration::from_secs(1800),
    );
    upload_archive(&folder(), &http).unwrap();
    (v, http)
}

/// The fixture archive holds messages but no recipients, so no chat in it
/// is accepted: every test reads past that seatbelt.
fn open(path: &Path) -> Replica {
    let mut r = Replica::open_full(path, &bundle().keys).unwrap();
    r.set_seatbelts(Seatbelts {
        include_unaccepted: true,
        ..Seatbelts::default()
    });
    r
}

fn sync_from(
    replica: &mut Replica,
    store: &dyn Store,
    from_start: bool,
) -> inkluse_client::Result<Synced> {
    let options = Options {
        page_size: PAGE,
        thresholds: THRESHOLDS,
        from_start,
        accept_revocation: None,
    };
    sync(replica, store, &bundle(), &options, T0_MS)
}

fn run(replica: &mut Replica, store: &dyn Store) -> inkluse_client::Result<Synced> {
    sync_from(replica, store, false)
}

/// A second connection to the replica's file that sees every table.
fn raw(path: &Path) -> Connection {
    let salt: [u8; 32] = std::fs::read(salt_path(path)).unwrap().try_into().unwrap();
    let b = bundle();
    let newest = b.keys.iter().max_by_key(|k| k.generation()).unwrap();
    let key: String = newest
        .local_key(&salt)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(&format!("PRAGMA key = \"x'{key}'\";"))
        .unwrap();
    conn
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// What the replica holds, independent of the order rows were written in:
/// every entry with its hash and class, the unreadable ones, the messages
/// with their text, and the media.
fn contents(path: &Path) -> BTreeSet<String> {
    let conn = raw(path);
    let mut out = BTreeSet::new();
    for (what, q) in [
        (
            "entry",
            "SELECT device, generation, epoch, seq, record_hash, sealed, kind, entry FROM entries",
        ),
        (
            "unreadable",
            "SELECT device, generation, epoch, seq, record_hash FROM unreadable",
        ),
        (
            "message",
            "SELECT chat, author, sent_ms, body, sealed FROM t_messages",
        ),
        (
            "media",
            "SELECT device, generation, epoch, seq, blob_id, sealed FROM t_media",
        ),
    ] {
        let mut st = conn.prepare(q).unwrap();
        let n = st.column_count();
        let mut rows = st.query([]).unwrap();
        while let Some(r) = rows.next().unwrap() {
            let cols: Vec<String> = (0..n)
                .map(|i| match r.get_ref(i).unwrap() {
                    ValueRef::Blob(b) => hex(b),
                    ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                    ValueRef::Integer(v) => v.to_string(),
                    ValueRef::Null => "null".into(),
                    ValueRef::Real(v) => v.to_string(),
                })
                .collect();
            out.insert(format!("{what} {}", cols.join(" ")));
        }
    }
    out
}

/// `(device, position, record hash)` of every stored entry.
fn entries(path: &Path) -> BTreeSet<(Vec<u8>, [u32; 3], Vec<u8>)> {
    let conn = raw(path);
    let mut st = conn
        .prepare("SELECT device, generation, epoch, seq, record_hash FROM entries")
        .unwrap();
    st.query_map([], |r| {
        Ok((r.get(0)?, [r.get(1)?, r.get(2)?, r.get(3)?], r.get(4)?))
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// Every table of the file whose any value contains `needle`.
fn tables_holding(path: &Path, needle: &[u8]) -> Vec<String> {
    let conn = raw(path);
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(tables.iter().any(|t| t == "fts_words_content"));
    let mut found = Vec::new();
    for t in tables {
        let mut st = conn.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
        let n = st.column_count();
        let mut rows = st.query([]).unwrap();
        while let Some(r) = rows.next().unwrap() {
            let hit = (0..n).any(|i| match r.get_ref(i).unwrap() {
                ValueRef::Blob(b) | ValueRef::Text(b) => {
                    b.windows(needle.len()).any(|w| w == needle)
                }
                _ => false,
            });
            if hit {
                found.push(t.clone());
                break;
            }
        }
    }
    found
}

fn hits(replica: &Replica, text: &str) -> Vec<String> {
    replica
        .search(text, &Filter::everything(), 10, 0)
        .unwrap()
        .into_iter()
        .filter_map(|h| h.message.body)
        .collect()
}

/// The replica a plain folder sync produces; what every other path must equal.
fn reference() -> &'static (PathBuf, BTreeSet<String>) {
    static R: OnceLock<(tempfile::TempDir, (PathBuf, BTreeSet<String>))> = OnceLock::new();
    &R.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reference.db");
        let synced = run(&mut open(&path), &folder()).unwrap();
        assert_eq!(synced.report.findings, vec![]);
        let c = contents(&path);
        (dir, (path, c))
    })
    .1
}

fn position_of(path: &Path, text: &str) -> (DeviceId, record::Position) {
    raw(path)
        .query_row(
            "SELECT o.device, o.generation, o.epoch, o.seq FROM observations o
             JOIN t_messages m ON o.object = 'message'
              AND o.object_key = m.chat || char(10) || m.author || char(10) || m.sent_ms
             WHERE m.body = ?1",
            [text],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?.try_into().unwrap(),
                    record::Position {
                        generation: r.get(1)?,
                        epoch: r.get(2)?,
                        seq: r.get(3)?,
                    },
                ))
            },
        )
        .unwrap()
}

#[test]
fn a_folder_and_a_vault_give_the_same_searchable_replica() {
    let f = fixture();
    let tmp = tempfile::tempdir().unwrap();
    let (reference_path, reference) = reference();

    let (_v, http) = vault(tmp.path());
    let path = tmp.path().join("vault.db");
    let mut replica = open(&path);
    let synced = run(&mut replica, &http).unwrap();
    assert_eq!(synced.report.findings, vec![]);
    assert_eq!(synced.report.directory_version, 3);
    assert_eq!(synced.report.devices.len(), 2);
    assert_eq!(&contents(&path), reference);

    // Every entry that counts, the redacted ones left out.
    let held = entries(reference_path);
    let of = |d: &DeviceId| held.iter().filter(|(dev, _, _)| dev[..] == d[..]).count();
    assert_eq!(of(&f.main_device), f.main_entries - f.redacted.len());
    assert_eq!(of(&f.revoked_device), f.revoked_entries_counting);

    let text = message_text(10);
    assert_eq!(hits(&replica, &text), vec![text]);
    assert_eq!(hits(&open(reference_path), &message_text(10)).len(), 1);
}

#[test]
fn a_second_sync_applies_nothing_new() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("r.db");
    let mut replica = open(&path);
    let first = run(&mut replica, &folder()).unwrap();
    assert!(first.applied.new > 0);
    let second = run(&mut replica, &folder()).unwrap();
    assert_eq!(second.applied.new, 0);
    assert_eq!(second.applied.withdrawn, 0);
    assert_eq!(second.report.findings, vec![]);
    assert_eq!(&contents(&path), &reference().1);
}

#[test]
fn every_entry_ends_under_a_seal() {
    // The archive's streams end in seals, while most batches close with a
    // mark: entries handed over as ed25519 are raised by the seal after them.
    let conn = raw(&reference().0);
    let classes: Vec<String> = conn
        .prepare("SELECT DISTINCT sealed FROM entries")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(classes, vec!["full".to_string()]);
    let unsealed: i64 = conn
        .query_row(
            "SELECT count(*) FROM t_messages WHERE sealed != 'full'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(unsealed, 0);
}

#[test]
fn the_revoked_device_counts_only_up_to_its_seal() {
    let f = fixture();
    assert!(f.revoked_entries_after_seal > 0);
    let cut = [
        f.revoked_at.generation,
        f.revoked_at.epoch,
        f.revoked_at.seq,
    ];
    let held = entries(&reference().0);
    assert!(
        held.iter()
            .any(|(d, p, _)| d[..] == f.revoked_device[..] && *p <= cut)
    );
    assert!(
        !held
            .iter()
            .any(|(d, p, _)| d[..] == f.revoked_device[..] && *p > cut)
    );
}

#[test]
fn the_redaction_leaves_nothing_of_its_targets() {
    let f = fixture();
    let (path, _) = reference();
    let conn = raw(path);
    for (device, p) in &f.redacted {
        let at = |table: &str| -> i64 {
            conn.query_row(
                &format!(
                    "SELECT count(*) FROM {table} WHERE device = ?1 AND generation = ?2 AND epoch = ?3 AND seq = ?4"
                ),
                rusqlite::params![&device[..], p.generation, p.epoch, p.seq],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(at("entries"), 0);
        assert_eq!(at("observations"), 0);
        assert_eq!(at("redacted"), 1);
    }
    let media: i64 = conn
        .query_row(
            "SELECT count(*) FROM t_media WHERE blob_id = ?1",
            [&f.redacted_blob[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(media, 0);
    // The note was opened and reached the replica.
    let suppressed: i64 = conn
        .query_row("SELECT count(*) FROM suppressed_identities", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(suppressed > 0);
}

#[test]
fn a_redaction_after_its_entry_removes_the_text_from_every_table_and_index() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("r.db");
    let mut replica = open(&path);
    run(&mut replica, &folder()).unwrap();
    let text = message_text(10);
    assert!(!tables_holding(&path, text.as_bytes()).is_empty());
    let (device, p) = position_of(&path, &text);

    let state = replica.state(STATE_KEY).unwrap().unwrap();
    let mut feed = Feed::new(&mut replica);
    feed.redaction(&VerifiedRedaction {
        name: "2".into(),
        targets: vec![(device, p, [0; 128])],
        blob_ids: vec![],
        wall_time_ms: T0_MS,
        note: None,
        statement: Default::default(),
    })
    .unwrap();
    feed.commit(&state).unwrap();
    assert_eq!(feed.applied.retracted, 1);

    assert_eq!(tables_holding(&path, text.as_bytes()), Vec::<String>::new());
    assert_eq!(hits(&replica, &text), Vec::<String>::new());
    assert_eq!(hits(&replica, &format!("k{:07}", 10)), Vec::<String>::new());
}

#[test]
fn a_retract_removes_what_it_covers() {
    let f = fixture();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("r.db");
    let mut replica = open(&path);
    run(&mut replica, &folder()).unwrap();
    let (device, cut) = position_of(&path, &message_text(10));
    assert_eq!(device, f.main_device);
    let before = entries(&path);

    let state = replica.state(STATE_KEY).unwrap().unwrap();
    let mut feed = Feed::new(&mut replica);
    feed.retract(&device, Some(cut)).unwrap();
    feed.commit(&state).unwrap();

    let cut3 = [cut.generation, cut.epoch, cut.seq];
    let after = entries(&path);
    let expected: BTreeSet<_> = before
        .iter()
        .filter(|(d, p, _)| d[..] != device[..] || *p <= cut3)
        .cloned()
        .collect();
    assert!(expected.len() < before.len());
    assert_eq!(after, expected);
    assert_eq!(hits(&replica, &message_text(10)), vec![message_text(10)]);
    assert_eq!(hits(&replica, &message_text(11)), Vec::<String>::new());
    assert_eq!(
        tables_holding(&path, message_text(11).as_bytes()),
        Vec::<String>::new()
    );
    // The other device is untouched; `None` takes all of a device.
    let mut feed = Feed::new(&mut replica);
    feed.retract(&f.revoked_device, None).unwrap();
    feed.commit(&state).unwrap();
    assert!(
        !entries(&path)
            .iter()
            .any(|(d, _, _)| d[..] == f.revoked_device[..])
    );
}

/// Hands over `left` entries, then fails as a crash would.
struct FailAfter<'r> {
    feed: Feed<'r>,
    left: usize,
}

impl Consumer for FailAfter<'_> {
    fn entry(&mut self, e: &VerifiedEntry<'_>) -> Result<(), ConsumerError> {
        if self.left == 0 {
            return Err("interrupted".into());
        }
        self.left -= 1;
        self.feed.entry(e)
    }
    fn sealed(&mut self, d: &DeviceId, through: record::Position) -> Result<(), ConsumerError> {
        self.feed.sealed(d, through)
    }
    fn redaction(&mut self, r: &VerifiedRedaction) -> Result<(), ConsumerError> {
        self.feed.redaction(r)
    }
    fn retract(
        &mut self,
        d: &DeviceId,
        after: Option<record::Position>,
    ) -> Result<(), ConsumerError> {
        self.feed.retract(d, after)
    }
    fn commit(&mut self, state: &[u8]) -> Result<(), ConsumerError> {
        self.feed.commit(state)
    }
}

#[test]
fn an_interrupted_sync_resumes_without_loss_or_repeat() {
    let tmp = tempfile::tempdir().unwrap();
    for left in [0, 70] {
        let path = tmp.path().join(format!("r{left}.db"));
        let mut replica = open(&path);
        let mut r = reader(&replica, &bundle(), PAGE).unwrap();
        let mut c = FailAfter {
            feed: Feed::new(&mut replica),
            left,
        };
        let stopped = r.sync(&folder(), &mut c, &THRESHOLDS, T0_MS);
        assert!(matches!(stopped, Err(Error::Consumer(_))), "{left}");
        let committed = c.feed.applied.new;
        if left > 0 {
            // Stopped in the middle: some pages are in, the rest is not.
            assert!(committed > 0 && committed < left as u64);
            assert!(replica.state(STATE_KEY).unwrap().is_some());
        }
        let resumed = run(&mut replica, &folder()).unwrap();
        assert_eq!(resumed.report.findings, vec![]);
        assert_eq!(&contents(&path), &reference().1, "{left}");
    }
}

#[test]
fn a_lying_vault_never_puts_a_refused_row_in() {
    let f = fixture();
    let tmp = tempfile::tempdir().unwrap();
    let (v, http) = vault(tmp.path());
    let honest = entries(&reference().0);
    let redacted: BTreeSet<(Vec<u8>, [u32; 3])> = f
        .redacted
        .iter()
        .map(|(d, p)| (d.to_vec(), [p.generation, p.epoch, p.seq]))
        .collect();
    // Each lie, and whether records it kept back are only asked for again
    // by reading from the start.
    let lies = [
        (
            Faults {
                tamper: vec![(3, 120), (40, 200), (90, 100)],
                ..Faults::default()
            },
            true,
        ),
        (
            Faults {
                drop_records: [5, 60].into_iter().collect(),
                ..Faults::default()
            },
            true,
        ),
        (
            Faults {
                reverse_pages: true,
                ..Faults::default()
            },
            false,
        ),
        (
            Faults {
                replay_from_start: true,
                ..Faults::default()
            },
            false,
        ),
        // A checkpoint pins a version the vault withholds: the sync stops,
        // and the next one picks up where it stopped.
        (
            Faults {
                directory_upto: Some(2),
                ..Faults::default()
            },
            false,
        ),
        (
            Faults {
                list_directory_extra: true,
                ..Faults::default()
            },
            false,
        ),
        (
            Faults {
                redactions_from: Some(1),
                ..Faults::default()
            },
            true,
        ),
        (
            Faults {
                lie_head: Some(None),
                hide_newest_seal: true,
                ..Faults::default()
            },
            false,
        ),
    ];
    for (i, (lie, rescan)) in lies.into_iter().enumerate() {
        let path = tmp.path().join(format!("lie{i}.db"));
        let mut replica = open(&path);
        v.set_faults(lie.clone());
        // Stopping is fine; what lands must be what the honest archive holds.
        let lied = run(&mut replica, &http);
        let held = entries(&path);
        assert!(held.is_subset(&honest), "{lie:?}: {lied:?}");
        assert!(
            !held
                .iter()
                .any(|(d, p, _)| redacted.contains(&(d.clone(), *p))),
            "{lie:?}"
        );
        v.set_faults(Faults::default());
        let healed = sync_from(&mut replica, &http, rescan).unwrap();
        assert_eq!(healed.report.findings, vec![], "{lie:?}");
        assert_eq!(&contents(&path), &reference().1, "{lie:?}");
    }
}

#[test]
fn a_commit_the_replica_refuses_lands_nothing_of_its_page() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("r.db");
    let mut replica = open(&path);
    // Another record at a position the archive holds: applying the page that
    // brings the real one is refused as a whole.
    let (device, p) = position_of(&reference().0, &message_text(70));
    raw(&path)
        .execute(
            "INSERT INTO entries VALUES (?1, ?2, ?3, ?4, zeroblob(128), 'ed25519', 'observation', x'')",
            rusqlite::params![&device[..], p.generation, p.epoch, p.seq],
        )
        .unwrap();
    match run(&mut replica, &folder()) {
        Err(Error::Consumer(e)) => assert!(matches!(
            e.downcast_ref::<inkluse_replica::Error>(),
            Some(inkluse_replica::Error::Conflict(_))
        )),
        other => panic!("{other:?}"),
    }
    raw(&path)
        .execute(
            "DELETE FROM entries WHERE device = ?1 AND generation = ?2 AND epoch = ?3 AND seq = ?4",
            rusqlite::params![&device[..], p.generation, p.epoch, p.seq],
        )
        .unwrap();
    let resumed = run(&mut replica, &folder()).unwrap();
    assert_eq!(resumed.report.findings, vec![]);
    assert_eq!(&contents(&path), &reference().1);
}

#[test]
fn a_revocation_seen_late_retracts_what_followed_the_seal() {
    let f = fixture();
    let tmp = tempfile::tempdir().unwrap();
    let src = folder();
    // A store from before the revocation: directory versions 1 and 2 and the
    // whole stream of the device revoked later.
    let early =
        FolderStore::create(tmp.path().join("early"), &f.owner_anchor, FolderMode::Vault).unwrap();
    for v in 1..=2 {
        early
            .put_statement(
                &src.get_statement(DIRECTORY, "main", Some(v))
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
    }
    let mut batch = Vec::new();
    let mut batches = 0;
    for s in src.list_records("", u32::MAX).unwrap().records {
        let h = s.header().unwrap();
        if h.device != f.revoked_device {
            continue;
        }
        let inkluse_client::store::Served::Record(bytes) = s else {
            panic!("the revoked device has no redaction")
        };
        batch.push(bytes);
        if h.kind.is_checkpoint() {
            let answer = early.append_batch(&f.revoked_device, &batch).unwrap();
            assert!(matches!(answer, BatchAnswer::Stored(_)));
            batch.clear();
            batches += 1;
        }
    }
    assert!(batches > 1 && batch.is_empty());

    let path = tmp.path().join("r.db");
    let mut replica = open(&path);
    let first = run(&mut replica, &early).unwrap();
    assert_eq!(
        first.applied.new as usize,
        f.revoked_entries_counting + f.revoked_entries_after_seal
    );
    // The store that knows the revocation: the reader reads it from the start
    // and takes back what followed the seal.
    let second = run(&mut replica, &src).unwrap();
    assert_eq!(second.report.findings, vec![]);
    assert_eq!(
        second.applied.withdrawn as usize,
        f.revoked_entries_after_seal
    );
    assert_eq!(&contents(&path), &reference().1);
}
