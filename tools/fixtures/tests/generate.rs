//! The generated archive verifies, and holds what its manifest says.

use std::collections::BTreeSet;

use inkluse_client::clocks::Thresholds;
use inkluse_client::read_key::ReadKey;
use inkluse_client::reader::{
    Consumer, ConsumerError, EntryContent, Reader, ReaderConfig, VerifiedEntry, VerifiedRedaction,
};
use inkluse_client::store::folder::{FolderMode, FolderStore};
use inkluse_client::store::{Served, Store};
use inkluse_core::keys::DeviceId;
use inkluse_core::proto;
use inkluse_core::record::{Header, Kind, Position, Record};
use inkluse_core::writer::{RunEnd, check_run};
use inkluse_fixtures::{Params, cached};
use prost::Message;

#[derive(Default)]
struct Count {
    per_device: std::collections::BTreeMap<DeviceId, usize>,
    redacted: BTreeSet<(DeviceId, Position)>,
    kinds: BTreeSet<&'static str>,
}

impl Consumer for Count {
    fn entry(&mut self, e: &VerifiedEntry<'_>) -> Result<(), ConsumerError> {
        *self.per_device.entry(e.device).or_default() += 1;
        match e.content {
            EntryContent::Opened(b) => {
                self.kinds.insert(match proto::Entry::decode(b)?.kind {
                    Some(proto::entry::Kind::Observation(_)) => "observation",
                    Some(proto::entry::Kind::Media(_)) => "media",
                    Some(proto::entry::Kind::ImportReport(_)) => "import_report",
                    None => "none",
                });
            }
            EntryContent::Redacted => {
                self.redacted.insert((e.device, e.position));
            }
            EntryContent::Unreadable | EntryContent::NoKey => {
                panic!("every entry opens with the read key")
            }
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

fn fixture() -> inkluse_fixtures::Fixture {
    cached(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
        &Params {
            seed: [4; 32],
            entries: 120,
            blobs: 4,
        },
    )
    .unwrap()
}

#[test]
fn the_archive_verifies_with_the_counts_it_claims() {
    let f = fixture();
    let store = FolderStore::open(&f.archive, FolderMode::Vault).unwrap();
    assert_eq!(
        store.unexpected_files().unwrap(),
        Vec::<std::path::PathBuf>::new()
    );
    let read_key = ReadKey::from_text(&f.read_key).unwrap();
    assert_eq!(read_key.keys.len(), 2);
    let mut reader = Reader::new(
        ReaderConfig {
            owner_anchor: read_key.owner_anchor,
            keys: read_key.keys,
            floor: read_key.floor,
            page_size: 50,
        },
        None,
    )
    .unwrap();
    let mut c = Count::default();
    let thresholds = Thresholds {
        warning_ms: 48 * 3_600_000,
        alarm_ms: 72 * 3_600_000,
        seal_warning_ms: 240 * 3_600_000,
        seal_alarm_ms: 336 * 3_600_000,
        skew_ms: 300_000,
    };
    let report = reader
        .sync(&store, &mut c, &thresholds, inkluse_fixtures::T0_MS)
        .unwrap();
    assert_eq!(report.findings, vec![]);
    assert_eq!(report.directory_version, 3);
    assert_eq!(c.per_device[&f.main_device], f.main_entries);
    assert_eq!(c.per_device[&f.revoked_device], f.revoked_entries_counting);
    assert!(
        f.revoked_entries_after_seal > 0,
        "the revocation cuts something"
    );
    assert_eq!(
        c.redacted,
        f.redacted.iter().copied().collect::<BTreeSet<_>>()
    );
    assert_eq!(c.redacted.len(), 2);
    assert_eq!(
        c.kinds,
        ["import_report", "media", "observation"]
            .into_iter()
            .collect()
    );
    // Both generations were written.
    let generations: BTreeSet<u32> = report
        .devices
        .iter()
        .filter_map(|d| d.head.map(|h| h[0]))
        .collect();
    assert!(generations.contains(&2));
}

/// Every closed epoch of the main device is a run core's writer rule
/// accepts: one that finished, or one a dangling epoch's recovery closed;
/// an epoch that a generation change closes is not a run.
#[test]
fn every_run_the_writer_wrote_follows_the_writer_rule() {
    let f = fixture();
    let store = FolderStore::open(&f.archive, FolderMode::Vault).unwrap();
    let records: Vec<Vec<u8>> = store
        .list_records("", u32::MAX)
        .unwrap()
        .records
        .into_iter()
        .filter_map(|s| match s {
            Served::Record(r) => Some(r),
            Served::Tombstone(_) => None,
        })
        .filter(|r| Header::parse(r).unwrap().device == f.main_device)
        .collect();
    let mut epochs: Vec<Vec<Vec<u8>>> = Vec::new();
    for r in records {
        if Header::parse(&r).unwrap().kind == Kind::Open {
            epochs.push(Vec::new());
        }
        epochs.last_mut().unwrap().push(r);
    }
    let is_final = |r: &[u8]| {
        let rec = Record::parse(r).unwrap();
        rec.header.kind.is_checkpoint() && rec.checkpoint_msg().unwrap().is_final
    };
    let mut unsealed = false;
    let mut runs = 0;
    for (i, epoch) in epochs.iter().enumerate() {
        let generation = |e: &Vec<Vec<u8>>| Header::parse(&e[0]).unwrap().generation;
        let closes_generation = epochs
            .get(i + 1)
            .is_some_and(|next| generation(next) > generation(epoch));
        if !is_final(epoch.last().unwrap()) || closes_generation {
            unsealed = epoch.iter().fold(unsealed, |u, r| {
                inkluse_core::writer::stands_unsealed(u, Header::parse(r).unwrap().kind)
            });
            continue;
        }
        unsealed = check_run(unsealed, false, epoch, RunEnd::Finished)
            .or_else(|_| check_run(unsealed, false, epoch, RunEnd::Cancelled))
            .unwrap_or_else(|e| panic!("epoch {i}: {e}"));
        runs += 1;
    }
    assert!(runs >= 6, "{runs} runs");
    assert!(!unsealed, "the archive ends sealed");
}
