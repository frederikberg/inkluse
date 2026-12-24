//! Syncing a store into the replica: the client's [`Reader`] verifies and
//! opens, [`Feed`] turns what it hands over into [`Update`]s, and every
//! commit applies them together with the reader state in one transaction,
//! so a sync stopped at any point resumes from the last commit without loss
//! or repeat.

use inkluse_client::clocks::{SealClass, Thresholds};
use inkluse_client::read_key::ReadKey;
use inkluse_client::reader::{
    Consumer, ConsumerError, EntryContent, Reader, ReaderConfig, SyncReport, VerifiedEntry,
    VerifiedRedaction,
};
use inkluse_client::store::Store;
use inkluse_core::keys::DeviceId;
use inkluse_core::proto;
use inkluse_core::record;
use prost::Message;

use crate::{Applied, Position, Replica, Sealed, Update};

/// The [`Replica::state`] key the reader state is kept under.
pub const STATE_KEY: &str = "reader";

/// How a sync reads; configuration, no defaults.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Records asked for per request; each page is one commit.
    pub page_size: u32,
    pub thresholds: Thresholds,
    /// Read the store from its first record again. Records a store withheld,
    /// reordered past the end or broke (`Waiting`, `Refused`) are not asked
    /// for again otherwise; what was verified before comes as repeats.
    pub from_start: bool,
    /// The device whose revocation this sync applies even where it cuts
    /// below a seal the copy verified in full: the owner confirmed it.
    pub accept_revocation: Option<DeviceId>,
}

/// What one sync did.
#[derive(Debug)]
pub struct Synced {
    /// The reader's report, as it returned it.
    pub report: SyncReport,
    pub applied: Applied,
    /// Entries of a generation the bundle holds no key for; none is stored.
    pub no_key: u64,
}

/// A reader for `bundle` that continues from the state the replica holds.
/// An index keeps no content of other devices, so its reader applies every
/// revocation as the device list names it; a full copy's stops at one that
/// cuts below a seal it verified in full.
pub fn reader(
    replica: &Replica,
    bundle: &ReadKey,
    page_size: u32,
) -> inkluse_client::Result<Reader> {
    let state = replica
        .state(STATE_KEY)
        .map_err(|e| inkluse_client::Error::Consumer(Box::new(e)))?;
    let mut reader = Reader::new(
        ReaderConfig {
            owner_anchor: bundle.owner_anchor,
            keys: bundle.keys.clone(),
            floor: bundle.floor,
            page_size,
        },
        state.as_deref(),
    )?;
    if replica.profile() == crate::Profile::Index {
        reader.follow_revocations();
    }
    Ok(reader)
}

/// Syncs everything `store` holds after the replica's last commit into it.
///
/// Findings that do not stop come back in the report. A finding that stops
/// returns [`inkluse_client::Error::Alarm`] after committing what was
/// verified before it; a replica error returns
/// [`inkluse_client::Error::Consumer`] wrapping [`crate::Error`], with
/// nothing of the failed commit applied. Either way the next call continues
/// from the last commit.
pub fn sync(
    replica: &mut Replica,
    store: &dyn Store,
    bundle: &ReadKey,
    options: &Options,
    now_ms: i64,
) -> inkluse_client::Result<Synced> {
    let mut reader = reader(replica, bundle, options.page_size)?;
    if options.from_start {
        reader.reset_cursor();
    }
    if let Some(d) = options.accept_revocation {
        reader.accept_revocation(d);
    }
    let mut feed = Feed::new(replica);
    let report = reader.sync(store, &mut feed, &options.thresholds, now_ms)?;
    Ok(Synced {
        report,
        applied: feed.applied,
        no_key: feed.no_key,
    })
}

/// The [`Consumer`] that writes into a replica. It holds what it is handed
/// until [`Consumer::commit`], which applies all of it with the reader state.
pub struct Feed<'r> {
    replica: &'r mut Replica,
    pending: Vec<Update>,
    pub applied: Applied,
    pub no_key: u64,
}

impl<'r> Feed<'r> {
    pub fn new(replica: &'r mut Replica) -> Self {
        Feed {
            replica,
            pending: Vec::new(),
            applied: Applied::default(),
            no_key: 0,
        }
    }
}

impl Consumer for Feed<'_> {
    fn entry(&mut self, e: &VerifiedEntry<'_>) -> Result<(), ConsumerError> {
        let position = Position::new(e.device, e.position);
        match e.content {
            EntryContent::Opened(bytes) => self.pending.push(Update::Entry {
                position,
                record_hash: e.rh,
                sealed: match e.class {
                    SealClass::Ed25519 => Sealed::Ed25519,
                    SealClass::Full => Sealed::Full,
                },
                entry: bytes.to_vec(),
            }),
            EntryContent::Unreadable => self.pending.push(Update::Unreadable {
                position,
                record_hash: e.rh,
            }),
            // The redaction statement itself reached the replica first.
            EntryContent::Redacted => {}
            EntryContent::NoKey => self.no_key += 1,
        }
        Ok(())
    }

    fn sealed(
        &mut self,
        device: &DeviceId,
        through: record::Position,
    ) -> Result<(), ConsumerError> {
        self.pending.push(Update::Seal {
            device: *device,
            through,
        });
        Ok(())
    }

    fn redaction(&mut self, r: &VerifiedRedaction) -> Result<(), ConsumerError> {
        let note = r
            .note
            .as_deref()
            .map(proto::RedactionNote::decode)
            .transpose()
            .map_err(|_| format!("the note of redaction {} does not decode", r.name))?;
        let statement = proto::Redaction {
            targets: r
                .targets
                .iter()
                .map(|(device, p, body_hash)| proto::RedactionTarget {
                    device: device.to_vec().into(),
                    r#gen: p.generation,
                    epoch: p.epoch,
                    seq: p.seq,
                    body_hash: body_hash.to_vec().into(),
                })
                .collect(),
            blob_ids: r.blob_ids.iter().map(|b| b.to_vec().into()).collect(),
            wall_time_ms: r.wall_time_ms,
            ..Default::default()
        };
        self.pending.push(Update::Redaction { statement, note });
        Ok(())
    }

    fn retract(
        &mut self,
        device: &DeviceId,
        after: Option<record::Position>,
    ) -> Result<(), ConsumerError> {
        self.pending.push(Update::Retract {
            device: *device,
            after,
        });
        Ok(())
    }

    fn commit(&mut self, state: &[u8]) -> Result<(), ConsumerError> {
        let updates = std::mem::take(&mut self.pending);
        self.applied += self.replica.apply(&updates, &[(STATE_KEY, state)])?;
        Ok(())
    }
}
