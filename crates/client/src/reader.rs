//! The reader (spec/format.md §8, §9.3, §10.3): sync by cursor, the
//! directory chain with floor and pins, redactions first and on every sync,
//! revoked streams only up to their seal, forks, and the two clocks.
//!
//! The reader stores nothing searchable. It hands verified, opened entries
//! to a [`Consumer`] and gives it the reader state to persist together with
//! what it applied ([`Consumer::commit`]); [`Reader::new`] takes that state
//! back.
//!
//! What a store can do to a reader, and what the reader does about it:
//! - serve junk, drop, reorder or replay records: nothing is applied that
//!   does not continue the verified head under a valid checkpoint; reordered
//!   records wait until they continue it, replays of verified records are
//!   recognised, the rest is reported;
//! - withhold the newest records or claim a head it does not serve: reported
//!   by comparing the store's tenant summary with the verified heads;
//! - withhold or roll back the directory or a redaction: reported, and a
//!   rollback or fork of the directory stops the sync;
//! - serve two validly signed histories of one device: the device is forked,
//!   nothing after the fork point counts until a revocation resolves it.

use std::collections::{BTreeMap, BTreeSet};

use inkluse_core::chain::{ChainKey, t_next};
use inkluse_core::directory::{Revocation, VerifiedDirectory, check_candidate, note_retirements};
use inkluse_core::keys::{DeviceId, OwnerAnchor, ReaderKey, TenantId, tenant_id};
use inkluse_core::proto;
use inkluse_core::record::{Header, Kind, Pin, Position, Record};
use inkluse_core::statement::{REDACTION, open_note, redaction_number, verify_statement};
use inkluse_core::stream::{Head, Rules, SignatureCheck, Stored, apply_batch, reaches_revocation};
use inkluse_core::text::{b64url_decode, b64url_encode};
use serde::{Deserialize, Serialize};

use crate::clocks::{DeviceClock, SealClass, Thresholds, Verdict, class_of, judge};
use crate::directory::{current_version, fetch_versions};
use crate::error::{Error, Result};
use crate::rules::continues;
use crate::store::folder::{decode_redaction, decode_statement};
use crate::store::{Served, Store, segment};

pub type ConsumerError = Box<dyn std::error::Error + Send + Sync>;

/// What a verified entry holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryContent<'a> {
    /// The encoded `Entry` (spec/proto/inkluse/v1/entry.proto).
    Opened(&'a [u8]),
    /// A redaction statement names it; its bytes are not handed over.
    Redacted,
    /// Under a valid checkpoint but does not open (§5.4).
    Unreadable,
    /// The reader holds no key of its generation (or none at all). Once a
    /// reader with the same state holds that key, the entry comes again,
    /// opened.
    NoKey,
}

/// One entry under a valid checkpoint, in stream order.
#[derive(Clone, Copy, Debug)]
pub struct VerifiedEntry<'a> {
    pub device: DeviceId,
    pub position: Position,
    pub rh: [u8; 128],
    pub content: EntryContent<'a>,
    /// Class at the time it is handed over; a later seal raises it
    /// ([`Consumer::sealed`]).
    pub class: SealClass,
}

/// A redaction statement, verified with all three owner signatures.
#[derive(Clone, Debug)]
pub struct VerifiedRedaction {
    pub name: String,
    /// `(device, position, H2(body))`.
    pub targets: Vec<(DeviceId, Position, [u8; 128])>,
    pub blob_ids: Vec<[u8; 16]>,
    pub wall_time_ms: i64,
    /// The opened `RedactionNote`, if the reader holds the note's key.
    pub note: Option<Vec<u8>>,
    /// The statement's body as verified.
    pub statement: proto::Redaction,
}

/// Where verified records go. Every call may fail; the sync stops there and
/// commits nothing more, so the consumer drops what it was handed since its
/// last commit.
pub trait Consumer {
    /// A verified entry, at most once per position: again only after a
    /// [`Consumer::retract`] covering it, or opened after it came as
    /// [`EntryContent::NoKey`].
    fn entry(&mut self, e: &VerifiedEntry<'_>) -> Result<(), ConsumerError>;
    /// Every record of `device` at or before `through` is class full now.
    fn sealed(&mut self, device: &DeviceId, through: Position) -> Result<(), ConsumerError>;
    /// A new redaction: delete rows, index entries and media derived from
    /// its targets and blobs. Handed over before any record is read.
    fn redaction(&mut self, r: &VerifiedRedaction) -> Result<(), ConsumerError>;
    /// Records of `device` after `after` (all, with `None`) no longer count:
    /// a revocation cut or a fork.
    fn retract(&mut self, device: &DeviceId, after: Option<Position>) -> Result<(), ConsumerError>;
    /// Persist `state` together with everything handed over since the last
    /// commit, atomically.
    fn commit(&mut self, state: &[u8]) -> Result<(), ConsumerError>;
}

/// A consumer that keeps nothing but the last state; for keyless
/// verification.
#[derive(Default)]
pub struct NullConsumer {
    pub state: Option<Vec<u8>>,
    pub entries: u64,
}

impl Consumer for NullConsumer {
    fn entry(&mut self, _: &VerifiedEntry<'_>) -> Result<(), ConsumerError> {
        self.entries += 1;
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
    fn commit(&mut self, state: &[u8]) -> Result<(), ConsumerError> {
        self.state = Some(state.to_vec());
        Ok(())
    }
}

pub struct ReaderConfig {
    pub owner_anchor: OwnerAnchor,
    /// The read key's generation keys; empty for keyless verification.
    pub keys: Vec<ReaderKey>,
    /// The floor it was issued or configured with: the read key's pin, or the
    /// keyless status configuration's.
    pub floor: Option<Pin>,
    pub page_size: u32,
}

/// Something a store did that a reader must not believe. Each is reported;
/// those marked in [`Finding::stops`] also stop the sync.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Finding {
    /// A directory version below the verified one, a pin above the current,
    /// or a version that is listed but not served.
    DirectoryRollback { detail: String },
    /// A pin or a version whose hash differs from the verified one.
    DirectoryFork { detail: String },
    /// A redaction number missing, or fewer than verified before.
    RedactionWithheld { detail: String },
    /// A batch that does not verify; nothing of it was applied.
    Refused {
        device: String,
        at: [u32; 3],
        reason: String,
    },
    /// Records that do not continue the verified head and did not by the
    /// end of the sync: dropped, reordered or withheld by the store.
    Waiting {
        device: String,
        from: [u32; 3],
        records: usize,
    },
    /// Two different records at one position, at least one validly signed.
    Forked { device: String, at: [u32; 3] },
    /// Records of a device the directory does not list.
    UnknownDevice { device: String, records: usize },
    /// The store's own head for a stream disagrees with what it served.
    HeadMismatch { device: String, detail: String },
    /// A revoked device's stream does not reach its last valid seal.
    RevokedStreamCut { device: String },
    /// The device list revokes a device below a seal this reader verified
    /// with all three signatures (`cut` is the last valid seal it names,
    /// none for "no valid seal"). Nothing is retracted until the owner
    /// accepts it ([`Reader::accept_revocation`]).
    RevocationBelowSeal {
        device: String,
        verified_seal: [u32; 3],
        verified_seal_wall_ms: i64,
        cut: Option<[u32; 3]>,
    },
}

impl Finding {
    pub fn stops(&self) -> bool {
        matches!(
            self,
            Finding::DirectoryRollback { .. }
                | Finding::DirectoryFork { .. }
                | Finding::RevocationBelowSeal { .. }
        )
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DeviceReport {
    pub device: String,
    pub revoked: bool,
    pub head: Option<[u32; 3]>,
    pub clock: DeviceClock,
    pub verdict: Verdict,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SyncReport {
    pub directory_version: u64,
    pub redactions: usize,
    pub records_seen: u64,
    pub entries: u64,
    pub unreadable: u64,
    pub findings: Vec<Finding>,
    pub devices: Vec<DeviceReport>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum DeviceStatus {
    Active,
    /// Forked at this position: nothing of it counts from there.
    Forked([u32; 3]),
    /// Revoked with no valid seal, or its stream does not reach it.
    NothingCounts,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct HeadState {
    pos: [u32; 3],
    t: String,
    u_prev: String,
    last_rh: String,
    is_final: bool,
    sealed: bool,
    wall_time_ms: i64,
    newest_seal_wall_ms: Option<i64>,
    epoch_bytes: u64,
    /// The head was verified with all three signatures of a seal.
    full_check: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DeviceState {
    head: Option<HeadState>,
    /// Every verified checkpoint, for replays, forks and revocation cuts.
    checkpoints: Vec<HeadState>,
    /// Served records not applied yet, as segment frames.
    pending: Vec<String>,
    /// Batches of a revoked device held until its stream reaches the seal.
    held: Vec<Vec<String>>,
    /// Where the held batches end.
    held_head: Option<HeadState>,
    clock: DeviceClock,
    status: DeviceStatus,
    revocation_seen: bool,
}

impl Default for DeviceState {
    fn default() -> Self {
        DeviceState {
            head: None,
            checkpoints: Vec::new(),
            pending: Vec::new(),
            held: Vec::new(),
            held_head: None,
            clock: DeviceClock::default(),
            status: DeviceStatus::Active,
            revocation_seen: false,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ReaderState {
    format: u32,
    /// The store the cursor belongs to.
    location: String,
    cursor: String,
    /// The current directory statement, base64url.
    directory: Option<String>,
    /// `H2(body)` of versions 1, 2, …, base64url.
    directory_hashes: Vec<String>,
    /// `H2` of each verified redaction statement, by number from 1.
    redactions: Vec<String>,
    /// Every redaction target: device hex, position, body hash.
    redacted: Vec<(String, [u32; 3], String)>,
    devices: BTreeMap<String, DeviceState>,
    /// Generations whose entries were handed over as [`EntryContent::NoKey`];
    /// a reader holding the key reads from the start and hands them over
    /// again, opened.
    #[serde(default)]
    keyless: BTreeSet<u32>,
    /// When the directory chain first retired each generation; `None` in a
    /// state written before it was kept, filled from version 1 at the next
    /// directory refresh.
    #[serde(default)]
    retired: Option<BTreeMap<u32, i64>>,
}

const STATE_FORMAT: u32 = 1;
/// A reader checks every signature, all three of a seal.
const READER_CHECK: SignatureCheck = SignatureCheck::Full;

pub struct Reader {
    config: ReaderConfig,
    tenant: TenantId,
    state: ReaderState,
    directory: Option<VerifiedDirectory>,
    /// Keyless generations this sync hands over again, now with their key.
    redeliver: BTreeSet<u32>,
    /// A device whose records syncs do not ask for ([`Reader::leave_out`]).
    left_out: Option<DeviceId>,
    /// Revocations that cut below a seal verified in full are applied only
    /// for these devices ([`Reader::accept_revocation`]), or for every
    /// device after [`Reader::follow_revocations`].
    accepted: BTreeSet<DeviceId>,
    follow_revocations: bool,
}

/// An entry's content once its generation's key was tried.
enum Opened {
    Plain(Vec<u8>),
    Unreadable,
    NoKey,
}

fn pos3(p: &Position) -> [u32; 3] {
    [p.generation, p.epoch, p.seq]
}

fn pos_of(a: [u32; 3]) -> Position {
    Position {
        generation: a[0],
        epoch: a[1],
        seq: a[2],
    }
}

fn h128(s: &str) -> Result<[u8; 128]> {
    b64url_decode(s)?
        .try_into()
        .map_err(|_| Error::Protocol("reader state: a hash is not 128 bytes".into()))
}

impl HeadState {
    fn of(h: &Head) -> Self {
        HeadState {
            pos: pos3(&h.pos),
            t: b64url_encode(&h.t),
            u_prev: b64url_encode(&h.u_prev),
            last_rh: b64url_encode(&h.last_rh),
            is_final: h.is_final,
            sealed: h.sealed,
            wall_time_ms: h.wall_time_ms,
            newest_seal_wall_ms: h.newest_seal_wall_ms,
            epoch_bytes: h.epoch_bytes,
            full_check: h.signatures == SignatureCheck::Full,
        }
    }

    fn head(&self) -> Result<Head> {
        Ok(Head {
            pos: pos_of(self.pos),
            t: h128(&self.t)?,
            u_prev: h128(&self.u_prev)?,
            last_rh: h128(&self.last_rh)?,
            is_final: self.is_final,
            sealed: self.sealed,
            wall_time_ms: self.wall_time_ms,
            newest_seal_wall_ms: self.newest_seal_wall_ms,
            epoch_bytes: self.epoch_bytes,
            signatures: if self.full_check {
                SignatureCheck::Full
            } else {
                SignatureCheck::Ed25519Only
            },
        })
    }
}

fn hex(d: &DeviceId) -> String {
    inkluse_core::text::hex_encode(d)
}

fn frame_of(s: &Served) -> String {
    let mut b = Vec::new();
    segment::encode(s, &mut b);
    b64url_encode(&b)
}

fn served_of(s: &str) -> Result<Served> {
    let b = b64url_decode(s)?;
    let (mut v, _) = segment::decode(&b, "reader state")?;
    v.pop()
        .filter(|_| v.is_empty())
        .ok_or_else(|| Error::Protocol("reader state: a frame does not decode".into()))
}

/// What a revocation below a verified seal means, for the person who must
/// decide on it.
fn revocation_sentence(f: &Finding) -> String {
    let Finding::RevocationBelowSeal {
        device,
        verified_seal,
        verified_seal_wall_ms,
        cut,
    } = f
    else {
        unreachable!("only revocations below a seal")
    };
    let at = match cut {
        Some(c) => format!("at its seal {c:?}"),
        None => "with no valid seal".into(),
    };
    format!(
        "the device list revokes device {device} {at}, below its seal {verified_seal:?} of {} \
         that this copy verified with all three signatures. Nothing was removed. Accepting the \
         revocation removes from this copy what that device archived after the cut: accept it \
         only if its owner answered it as lost and means that cut; otherwise the vault showed \
         the device that answered an older seal than it holds",
        crate::iso(*verified_seal_wall_ms)
    )
}

fn consumer_err(e: ConsumerError) -> Error {
    Error::Consumer(e)
}

impl Reader {
    /// A reader with the state its consumer last committed (`None` for a
    /// fresh reader).
    pub fn new(config: ReaderConfig, state: Option<&[u8]>) -> Result<Self> {
        let tenant = tenant_id(&config.owner_anchor);
        let state: ReaderState = match state {
            Some(b) => serde_json::from_slice(b)
                .map_err(|e| Error::Protocol(format!("reader state: {e}")))?,
            None => ReaderState {
                format: STATE_FORMAT,
                ..ReaderState::default()
            },
        };
        if state.format != STATE_FORMAT {
            return Err(Error::Protocol(format!(
                "reader state format {} is not {STATE_FORMAT}",
                state.format
            )));
        }
        let directory = state
            .directory
            .as_deref()
            .map(|d| -> Result<_> {
                let st = decode_statement(&b64url_decode(d)?)?;
                Ok(VerifiedDirectory::verify(&st, &config.owner_anchor)?)
            })
            .transpose()?;
        Ok(Reader {
            config,
            tenant,
            state,
            directory,
            redeliver: BTreeSet::new(),
            left_out: None,
            accepted: BTreeSet::new(),
            follow_revocations: false,
        })
    }

    /// Applies the revocation of `device` even where it cuts below a seal
    /// this reader verified in full: the owner confirmed the cut.
    pub fn accept_revocation(&mut self, device: DeviceId) {
        self.accepted.insert(device);
    }

    /// Applies every revocation as the directory names it, for a reader
    /// whose consumer keeps nothing a revocation could take from its owner
    /// (a phone's index, which learns the other devices' records).
    pub fn follow_revocations(&mut self) {
        self.follow_revocations = true;
    }

    /// Leaves `device`'s records out of every later sync of this reader: a
    /// writer's own index learns them from [`Reader::apply_own`] instead of
    /// downloading them back. The store's head of that stream is still
    /// compared with the verified one at the end of each sync, so records the
    /// reader was not handed show as [`Finding::HeadMismatch`].
    pub fn leave_out(&mut self, device: DeviceId) {
        self.left_out = Some(device);
    }

    /// Verifies `records` of `device`, batches its writer had acknowledged
    /// by the store, exactly as if the store had served them, hands what
    /// verifies to `consumer` and commits. Records that do not continue the
    /// verified head wait for the records before them, as served ones do.
    /// A reader that has not verified the directory yet reads it first. A
    /// batch that does not verify is [`Error::Protocol`], after what came
    /// before it was committed.
    pub fn apply_own(
        &mut self,
        store: &dyn Store,
        consumer: &mut dyn Consumer,
        device: &DeviceId,
        records: &[Vec<u8>],
    ) -> Result<()> {
        let device_hex = hex(device);
        self.state
            .devices
            .entry(device_hex.clone())
            .or_default()
            .pending
            .extend(records.iter().map(|r| frame_of(&Served::Record(r.clone()))));
        let mut report = SyncReport::default();
        let result = match self.directory {
            // The records are judged against the directory, read first.
            None => self.refresh_directory(store, &mut report),
            Some(_) => Ok(()),
        }
        .and_then(|()| self.process_device(&device_hex, store, consumer, &mut report));
        if let Err(e @ Error::Consumer(_)) = result {
            return Err(e);
        }
        let commit = consumer.commit(&self.state()).map_err(consumer_err);
        result?;
        commit?;
        match report.findings.first() {
            None => Ok(()),
            Some(f) => Err(Error::Protocol(format!(
                "a record this device's writer had stored does not verify: {f:?}"
            ))),
        }
    }

    /// The verified directory, if any.
    pub fn directory(&self) -> Option<&VerifiedDirectory> {
        self.directory.as_ref()
    }

    /// The state as the consumer would persist it.
    pub fn state(&self) -> Vec<u8> {
        serde_json::to_vec(&self.state).expect("serializable")
    }

    /// Reads from the start again on the next sync; verified records come
    /// again and are recognised as repeats. Records waiting for their turn
    /// are dropped, since they come again too: a junk record kept there
    /// would otherwise stand in for the real one at its position.
    pub fn reset_cursor(&mut self) {
        self.state.cursor.clear();
        for d in self.state.devices.values_mut() {
            d.pending.clear();
        }
    }

    /// The per-device clocks and verdicts from the persisted heads.
    pub fn device_reports(&self, thresholds: &Thresholds, now_ms: i64) -> Vec<DeviceReport> {
        let Some(dir) = &self.directory else {
            return Vec::new();
        };
        dir.devices
            .iter()
            .map(|d| {
                let st = self.state.devices.get(&hex(&d.id));
                let mut clock = st.map(|s| s.clock).unwrap_or_default();
                let head = st.and_then(|s| s.head.as_ref()).map(|h| h.pos);
                // A clock persisted before the generation was kept: the
                // head is the newest checkpoint.
                clock.checkpoint_generation = clock.checkpoint_generation.or(head.map(|p| p[0]));
                DeviceReport {
                    device: hex(&d.id),
                    revoked: d.revoked.is_some(),
                    head,
                    clock,
                    verdict: judge(
                        &clock,
                        d,
                        self.state.retired.as_ref().unwrap_or(&BTreeMap::new()),
                        thresholds,
                        now_ms,
                    ),
                }
            })
            .collect()
    }

    /// One sync: directory, redactions, revocations, every record after the
    /// cursor, the store's heads, the clocks. Returns the report; a finding
    /// that stops ends the sync with [`Error::Alarm`] after committing what
    /// was verified before it. After [`Error::Consumer`] this reader is ahead
    /// of what was committed: the next sync starts from a new reader with the
    /// committed state.
    pub fn sync(
        &mut self,
        store: &dyn Store,
        consumer: &mut dyn Consumer,
        thresholds: &Thresholds,
        now_ms: i64,
    ) -> Result<SyncReport> {
        let mut report = SyncReport::default();
        let result = self.sync_inner(store, consumer, &mut report);
        if let Err(e @ Error::Consumer(_)) = result {
            // The consumer holds less than this state covers: commit nothing.
            return Err(e);
        }
        let commit = consumer.commit(&self.state()).map_err(consumer_err);
        result?;
        commit?;
        report.devices = self.device_reports(thresholds, now_ms);
        Ok(report)
    }

    fn sync_inner(
        &mut self,
        store: &dyn Store,
        consumer: &mut dyn Consumer,
        report: &mut SyncReport,
    ) -> Result<()> {
        if self.state.location != store.location() {
            // Another store's cursor means nothing here: read it all; what was
            // verified comes again as repeats, or as a fork.
            self.state.location = store.location();
            self.state.cursor.clear();
        }
        self.redeliver = self
            .state
            .keyless
            .iter()
            .copied()
            .filter(|g| self.config.keys.iter().any(|k| k.generation() == *g))
            .collect();
        if !self.redeliver.is_empty() {
            // Entries handed over without their key come again as repeats.
            self.reset_cursor();
        }
        self.refresh_directory(store, report)?;
        self.load_redactions(store, consumer, report)?;
        report.redactions = self.state.redactions.len();
        self.apply_revocations(consumer, report)?;

        loop {
            let page = match &self.left_out {
                Some(d) => {
                    store.list_records_except(&self.state.cursor, self.config.page_size, d)?
                }
                None => store.list_records(&self.state.cursor, self.config.page_size)?,
            };
            if page.records.is_empty() {
                if self.left_out.is_none() || page.next_cursor == self.state.cursor {
                    break;
                }
                // Every record of the page was of the device left out.
                self.state.cursor = page.next_cursor;
                consumer.commit(&self.state()).map_err(consumer_err)?;
                continue;
            }
            if page.next_cursor == self.state.cursor {
                return Err(Error::Protocol(
                    "the store served records and kept the cursor unchanged".into(),
                ));
            }
            for s in &page.records {
                report.records_seen += 1;
                match s.header() {
                    Ok(h) => self
                        .state
                        .devices
                        .entry(hex(&h.device))
                        .or_default()
                        .pending
                        .push(frame_of(s)),
                    Err(e) => report.findings.push(Finding::Refused {
                        device: String::new(),
                        at: [0, 0, 0],
                        reason: format!("a record whose header does not parse: {e}"),
                    }),
                }
            }
            // The cursor moves only past a page that was processed: after a
            // stop the page is served again, and what was verified of it
            // comes as repeats.
            self.process_all(store, consumer, report)?;
            self.state.cursor = page.next_cursor;
            consumer.commit(&self.state()).map_err(consumer_err)?;
        }

        // Devices enrolled after the directory was read: look once more.
        let unknown =
            self.state.devices.keys().any(|d| {
                !self.state.devices[d].pending.is_empty() && self.device_entry(d).is_none()
            });
        if unknown {
            self.refresh_directory(store, report)?;
            self.apply_revocations(consumer, report)?;
        }
        // Records kept from a sync that stopped come no more from the store.
        self.process_all(store, consumer, report)?;
        for g in std::mem::take(&mut self.redeliver) {
            self.state.keyless.remove(&g);
        }
        for (d, st) in &self.state.devices {
            if st.pending.is_empty() {
                continue;
            }
            if self.device_entry(d).is_none() {
                report.findings.push(Finding::UnknownDevice {
                    device: d.clone(),
                    records: st.pending.len(),
                });
            } else {
                let from = served_of(&st.pending[0])?.header()?.position();
                report.findings.push(Finding::Waiting {
                    device: d.clone(),
                    from: pos3(&from),
                    records: st.pending.len(),
                });
            }
        }
        self.compare_heads(store, report)
    }

    fn device_entry(&self, device_hex: &str) -> Option<&inkluse_core::directory::DeviceEntry> {
        let dir = self.directory.as_ref()?;
        dir.devices.iter().find(|d| hex(&d.id) == device_hex)
    }

    fn refresh_directory(&mut self, store: &dyn Store, report: &mut SyncReport) -> Result<()> {
        let have = self.state.directory_hashes.len() as u64;
        let stop = |report: &mut SyncReport, f: Finding| {
            let msg = format!("{f:?}");
            report.findings.push(f);
            Err(Error::Alarm(msg))
        };
        let Some(latest) = current_version(store)? else {
            return stop(
                report,
                Finding::DirectoryRollback {
                    detail: if have == 0 {
                        "the store lists no directory".into()
                    } else {
                        format!("the store lists no directory; version {have} was verified")
                    },
                },
            );
        };
        if latest < have {
            return stop(
                report,
                Finding::DirectoryRollback {
                    detail: format!(
                        "the store lists directory version {latest}; version {have} was verified"
                    ),
                },
            );
        }
        if let Some(floor) = self.config.floor.filter(|_| have == 0) {
            if latest < floor.version {
                return stop(
                    report,
                    Finding::DirectoryRollback {
                        detail: format!(
                            "the store lists directory version {latest}, below the floor {}",
                            floor.version
                        ),
                    },
                );
            }
        }
        // A state that does not know when its generations were retired reads
        // the chain from version 1 again, and checks it against the hashes it
        // verified.
        let from = if self.state.retired.is_none() {
            0
        } else {
            have
        };
        let fetched = match fetch_versions(
            store,
            &self.config.owner_anchor,
            if from == 0 {
                None
            } else {
                self.directory.as_ref()
            },
            from,
            latest,
        ) {
            Ok(f) => f,
            Err(Error::Alarm(detail)) => {
                return stop(report, Finding::DirectoryRollback { detail });
            }
            Err(e) => return Err(e),
        };
        for (d, _) in &fetched {
            let i = d.pin.version as usize - 1;
            match self.state.directory_hashes.get(i) {
                Some(h) if h128(h)? != d.pin.body_hash => {
                    return stop(
                        report,
                        Finding::DirectoryFork {
                            detail: format!(
                                "directory version {} differs from the one verified before",
                                d.pin.version
                            ),
                        },
                    );
                }
                Some(_) => {}
                None => self
                    .state
                    .directory_hashes
                    .push(b64url_encode(&d.pin.body_hash)),
            }
        }
        let retired = self.state.retired.get_or_insert_default();
        for (d, _) in &fetched {
            note_retirements(retired, d);
        }
        if let Some(floor) = self.config.floor {
            if let Some(h) = self.state.directory_hashes.get(floor.version as usize - 1) {
                if h128(h)? != floor.body_hash {
                    return stop(
                        report,
                        Finding::DirectoryFork {
                            detail: format!(
                                "directory version {} differs from the floor's hash",
                                floor.version
                            ),
                        },
                    );
                }
            }
        }
        if let Some((d, bytes)) = fetched.into_iter().last() {
            self.state.directory = Some(b64url_encode(&bytes));
            self.directory = Some(d);
        }
        report.directory_version = latest;
        Ok(())
    }

    fn load_redactions(
        &mut self,
        store: &dyn Store,
        consumer: &mut dyn Consumer,
        report: &mut SyncReport,
    ) -> Result<()> {
        let mut numbers: Vec<u64> = store
            .list_statements(REDACTION)?
            .iter()
            .filter_map(|s| redaction_number(&s.name))
            .collect();
        numbers.sort_unstable();
        let contiguous = numbers.iter().enumerate().all(|(i, n)| *n == i as u64 + 1);
        if !contiguous {
            report.findings.push(Finding::RedactionWithheld {
                detail: format!("redaction numbers are not contiguous: {numbers:?}"),
            });
        }
        let known = self.state.redactions.len() as u64;
        let listed = numbers
            .iter()
            .enumerate()
            .take_while(|(i, n)| **n == *i as u64 + 1)
            .count() as u64;
        if listed < known {
            report.findings.push(Finding::RedactionWithheld {
                detail: format!(
                    "the store lists {listed} contiguous redactions; {known} were verified"
                ),
            });
        }
        let dir = self
            .directory
            .clone()
            .ok_or_else(|| Error::Alarm("no verified directory".into()))?;
        for n in known + 1..=listed {
            let name = n.to_string();
            let Some(bytes) = store.get_statement(REDACTION, &name, Some(1))? else {
                report.findings.push(Finding::RedactionWithheld {
                    detail: format!("redaction {n} is listed but not served"),
                });
                break;
            };
            let st = decode_statement(&bytes)?;
            if st.name != name {
                report.findings.push(Finding::RedactionWithheld {
                    detail: format!("asked for redaction {n}, served {}", st.name),
                });
                break;
            }
            if let Err(e) = verify_statement(&st, &dir.owner, &self.tenant, false) {
                report.findings.push(Finding::RedactionWithheld {
                    detail: format!("redaction {n} does not verify: {e}"),
                });
                break;
            }
            let body = decode_redaction(&st)?;
            let targets = crate::store::folder::redaction_targets(std::slice::from_ref(&st))?;
            let note = self
                .config
                .keys
                .iter()
                .find(|k| k.generation() == body.note_gen)
                .and_then(|rk| open_note(rk, &self.tenant, &name, &body.sealed_note).ok());
            let r = VerifiedRedaction {
                name,
                targets: targets.clone(),
                blob_ids: body
                    .blob_ids
                    .iter()
                    .filter_map(|b| <[u8; 16]>::try_from(b.as_ref()).ok())
                    .collect(),
                wall_time_ms: body.wall_time_ms,
                note,
                statement: body,
            };
            consumer.redaction(&r).map_err(consumer_err)?;
            for (d, p, h) in targets {
                self.state
                    .redacted
                    .push((hex(&d), pos3(&p), b64url_encode(&h)));
            }
            self.state
                .redactions
                .push(b64url_encode(&inkluse_core::h2(&bytes)));
        }
        Ok(())
    }

    /// Applies what the directory's revocations mean for verified streams.
    /// One that cuts below a seal this reader verified in full stops the
    /// sync before anything is retracted, unless the owner accepted it.
    fn apply_revocations(
        &mut self,
        consumer: &mut dyn Consumer,
        report: &mut SyncReport,
    ) -> Result<()> {
        let Some(dir) = self.directory.clone() else {
            return Ok(());
        };
        let mut stops = Vec::new();
        for d in &dir.devices {
            let Some(rev) = d.revoked else { continue };
            let Some(st) = self.state.devices.get(&hex(&d.id)) else {
                continue;
            };
            if st.revocation_seen || self.follow_revocations || self.accepted.contains(&d.id) {
                continue;
            }
            let cut = match rev {
                Revocation::NoValidSeal => None,
                Revocation::LastValidSeal {
                    generation,
                    epoch,
                    seq,
                    ..
                } => Some([generation, epoch, seq]),
            };
            let newest_full = st
                .checkpoints
                .iter()
                .filter(|c| c.sealed && c.full_check)
                .max_by_key(|c| c.pos);
            if let Some(seal) = newest_full.filter(|c| cut.is_none_or(|cut| c.pos > cut)) {
                stops.push(Finding::RevocationBelowSeal {
                    device: hex(&d.id),
                    verified_seal: seal.pos,
                    verified_seal_wall_ms: seal.wall_time_ms,
                    cut,
                });
            }
        }
        if !stops.is_empty() {
            let msg = stops
                .iter()
                .map(revocation_sentence)
                .collect::<Vec<_>>()
                .join("; ");
            report.findings.extend(stops);
            return Err(Error::Alarm(msg));
        }
        for d in &dir.devices {
            let Some(rev) = d.revoked else { continue };
            let st = self.state.devices.entry(hex(&d.id)).or_default();
            if st.revocation_seen {
                continue;
            }
            st.revocation_seen = true;
            match rev {
                Revocation::NoValidSeal => {
                    if st.head.is_some() {
                        consumer.retract(&d.id, None).map_err(consumer_err)?;
                    }
                    *st = DeviceState {
                        status: DeviceStatus::NothingCounts,
                        revocation_seen: true,
                        ..DeviceState::default()
                    };
                }
                Revocation::LastValidSeal {
                    generation,
                    epoch,
                    seq,
                    rh,
                } => {
                    let cut = Position {
                        generation,
                        epoch,
                        seq,
                    };
                    let Some(head) = st.head.as_ref().map(HeadState::head).transpose()? else {
                        continue;
                    };
                    if head.pos < cut {
                        // What was applied while the device was active stays
                        // until its stream fails to reach the seal; newer
                        // batches are held until it does.
                        continue;
                    }
                    let at_cut = st
                        .checkpoints
                        .iter()
                        .position(|c| c.pos == pos3(&cut))
                        .filter(|&i| h128(&st.checkpoints[i].last_rh).is_ok_and(|r| r == rh));
                    match at_cut {
                        Some(i) => {
                            if head.pos > cut {
                                consumer.retract(&d.id, Some(cut)).map_err(consumer_err)?;
                            }
                            st.checkpoints.truncate(i + 1);
                            st.head = Some(st.checkpoints[i].clone());
                            st.status = DeviceStatus::Active;
                        }
                        None => {
                            consumer.retract(&d.id, None).map_err(consumer_err)?;
                            *st = DeviceState {
                                status: DeviceStatus::NothingCounts,
                                revocation_seen: true,
                                ..DeviceState::default()
                            };
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn process_all(
        &mut self,
        store: &dyn Store,
        consumer: &mut dyn Consumer,
        report: &mut SyncReport,
    ) -> Result<()> {
        let devices: Vec<String> = self
            .state
            .devices
            .iter()
            .filter(|(_, s)| !s.pending.is_empty())
            .map(|(d, _)| d.clone())
            .collect();
        for d in devices {
            self.process_device(&d, store, consumer, report)?;
        }
        Ok(())
    }

    fn process_device(
        &mut self,
        device_hex: &str,
        store: &dyn Store,
        consumer: &mut dyn Consumer,
        report: &mut SyncReport,
    ) -> Result<()> {
        let Some(entry) = self.device_entry(device_hex).cloned() else {
            return Ok(());
        };
        let st = self.state.devices.get_mut(device_hex).expect("pending");
        if st.status != DeviceStatus::Active {
            st.pending.clear();
            return Ok(());
        }
        // Stream order; two different records at one position keep the first.
        let mut items: Vec<(Position, [u8; 128], Served)> = Vec::new();
        for f in std::mem::take(&mut st.pending) {
            let s = served_of(&f)?;
            let pos = s.header()?.position();
            let rh = s.rh()?;
            match items.iter().find(|(p, _, _)| *p == pos) {
                Some((_, r, _)) if *r == rh => {}
                Some(_) => report.findings.push(Finding::Refused {
                    device: device_hex.to_string(),
                    at: pos3(&pos),
                    reason: "a second, different record at one position".into(),
                }),
                None => items.push((pos, rh, s)),
            }
        }
        items.sort_by_key(|(p, _, _)| *p);
        let mut items: std::collections::VecDeque<_> = items.into();

        loop {
            let st = self.state.devices.get_mut(device_hex).expect("pending");
            if st.status != DeviceStatus::Active {
                items.clear();
                break;
            }
            let Some((first_pos, _, first)) = items.front() else {
                break;
            };
            let head = st
                .held_head
                .as_ref()
                .or(st.head.as_ref())
                .map(HeadState::head)
                .transpose()?;
            let first_header = first.header()?;
            let is_replay = head.is_some_and(|h| *first_pos <= h.pos);
            if !is_replay && !continues(head.as_ref(), &first_header) {
                break;
            }
            // The contiguous run up to the next checkpoint.
            let mut run: Vec<Served> = Vec::new();
            let mut expect = *first_pos;
            let mut closed = false;
            for (p, _, s) in items.iter() {
                if *p != expect {
                    break;
                }
                run.push(s.clone());
                if s.header()?.kind.is_checkpoint() {
                    closed = true;
                    break;
                }
                expect.seq += 1;
            }
            if !closed {
                break;
            }
            let taken: Vec<_> = items.drain(..run.len()).collect();
            let done = if is_replay {
                self.judge_replay(device_hex, &entry, run, consumer, report)
            } else {
                self.apply_run(device_hex, &entry, run, store, consumer, report)
            };
            if let Err(e) = done {
                // A stop keeps what was not verified for the next sync, which
                // may not see these records again: the cursor may be past them.
                let st = self.state.devices.get_mut(device_hex).expect("pending");
                st.pending = taken
                    .iter()
                    .chain(items.iter())
                    .map(|(_, _, s)| frame_of(s))
                    .collect();
                return Err(e);
            }
        }
        let st = self.state.devices.get_mut(device_hex).expect("pending");
        st.pending = items.iter().map(|(_, _, s)| frame_of(s)).collect();
        Ok(())
    }

    /// A run at positions already verified: a repeat if its chain lands on
    /// the verified checkpoint, otherwise a fork (when validly signed) or junk.
    fn judge_replay(
        &mut self,
        device_hex: &str,
        entry: &inkluse_core::directory::DeviceEntry,
        run: Vec<Served>,
        consumer: &mut dyn Consumer,
        report: &mut SyncReport,
    ) -> Result<()> {
        let st = self.state.devices.get_mut(device_hex).expect("known");
        let start = run[0].header()?.position();
        let end = run.last().expect("non-empty").header()?.position();
        let past_head = st.head.as_ref().is_none_or(|h| pos_of(h.pos) < start);
        if past_head && !st.held.is_empty() {
            // Beyond the verified head only held batches of a revoked device
            // lie; a run that repeats them is no fork.
            let held: BTreeSet<&String> = st.held.iter().flatten().collect();
            if run.iter().all(|s| held.contains(&frame_of(s))) {
                return Ok(());
            }
        }
        let before = if start.seq == 0 {
            None
        } else {
            let p = Position {
                seq: start.seq - 1,
                ..start
            };
            match st.checkpoints.iter().find(|c| c.pos == pos3(&p)) {
                Some(c) => Some(h128(&c.t)?),
                // Not at a verified batch boundary: nothing to compare with.
                None => return Ok(()),
            }
        };
        let mut t = before;
        for s in &run {
            let rh = s.rh()?;
            t = Some(match t {
                None => rh,
                Some(prev) => t_next(&prev, &rh),
            });
        }
        let verified = st.checkpoints.iter().find(|c| c.pos == pos3(&end));
        if let Some(c) = verified {
            if Some(h128(&c.t)?) == t {
                return self.redeliver_run(entry, &run, consumer, report);
            }
        }
        // Another history at verified positions: forked if the device signed it.
        let signed = match run.last() {
            Some(Served::Record(r)) => Record::parse(r)
                .and_then(|rec| rec.verify_signatures(&entry.keys, false))
                .is_ok(),
            _ => false,
        };
        if !signed {
            report.findings.push(Finding::Refused {
                device: device_hex.to_string(),
                at: pos3(&start),
                reason: "records at verified positions that do not match them".into(),
            });
            return Ok(());
        }
        report.findings.push(Finding::Forked {
            device: device_hex.to_string(),
            at: pos3(&start),
        });
        // Nothing after the fork point counts: back to the last verified
        // checkpoint before it.
        let keep = st.checkpoints.iter().rposition(|c| pos_of(c.pos) < start);
        let after = keep.map(|i| pos_of(st.checkpoints[i].pos));
        consumer.retract(&entry.id, after).map_err(consumer_err)?;
        match keep {
            Some(i) => {
                st.checkpoints.truncate(i + 1);
                st.head = Some(st.checkpoints[i].clone());
            }
            None => {
                st.checkpoints.clear();
                st.head = None;
            }
        }
        st.status = DeviceStatus::Forked(pos3(&start));
        st.held.clear();
        st.held_head = None;
        Ok(())
    }

    /// Hands over again, opened, the entries of a verified repeat whose
    /// generation was keyless when they came first.
    fn redeliver_run(
        &mut self,
        entry: &inkluse_core::directory::DeviceEntry,
        run: &[Served],
        consumer: &mut dyn Consumer,
        report: &mut SyncReport,
    ) -> Result<()> {
        if self.redeliver.is_empty() {
            return Ok(());
        }
        let device_hex = hex(&entry.id);
        let mut chain = None;
        for s in run {
            let Served::Record(rec) = s else { continue };
            let h = Header::parse(rec)?;
            let p3 = pos3(&h.position());
            if h.kind != Kind::Entry
                || !self.redeliver.contains(&h.generation)
                || self
                    .state
                    .redacted
                    .iter()
                    .any(|(d, p, _)| *d == device_hex && *p == p3)
            {
                continue;
            }
            // Class full when a seal checked in full covers it.
            let full = self.state.devices[&device_hex]
                .checkpoints
                .iter()
                .any(|c| c.sealed && c.full_check && c.pos >= p3);
            let opened = self.open(&entry.id, &h, rec, &mut chain);
            let content = match &opened {
                Opened::Plain(p) => EntryContent::Opened(p),
                Opened::Unreadable => {
                    report.unreadable += 1;
                    EntryContent::Unreadable
                }
                Opened::NoKey => continue,
            };
            report.entries += 1;
            consumer
                .entry(&VerifiedEntry {
                    device: entry.id,
                    position: h.position(),
                    rh: s.rh()?,
                    content,
                    class: if full {
                        SealClass::Full
                    } else {
                        SealClass::Ed25519
                    },
                })
                .map_err(consumer_err)?;
        }
        Ok(())
    }

    /// Opens an entry with the read key's key of its generation; `chain` keeps
    /// the chain key of the last `(generation, epoch)` opened.
    fn open(
        &self,
        device: &DeviceId,
        h: &Header,
        record: &[u8],
        chain: &mut Option<(u32, u32, ChainKey)>,
    ) -> Opened {
        let Some(rk) = self
            .config
            .keys
            .iter()
            .find(|k| k.generation() == h.generation)
        else {
            return Opened::NoKey;
        };
        let ck = match chain {
            Some((g, e, ck)) if (*g, *e) == (h.generation, h.epoch) => ck.clone(),
            _ => {
                let ck = ChainKey::at(rk.writer_key(device), h.epoch);
                *chain = Some((h.generation, h.epoch, ck.clone()));
                ck
            }
        };
        let ek = ck.epoch_key(&self.tenant, device, h.generation);
        match inkluse_core::entry::open_entry(&ek, record) {
            Ok(p) => Opened::Plain(p),
            Err(_) => Opened::Unreadable,
        }
    }

    fn apply_run(
        &mut self,
        device_hex: &str,
        entry: &inkluse_core::directory::DeviceEntry,
        run: Vec<Served>,
        store: &dyn Store,
        consumer: &mut dyn Consumer,
        report: &mut SyncReport,
    ) -> Result<()> {
        // A closing pin above the directory means a newer one exists or is
        // withheld: look again before judging.
        if let Some(Served::Record(r)) = run.last() {
            let pin = Record::parse(r)
                .and_then(|rec| rec.checkpoint_msg())
                .map(|m| m.directory);
            let have = self.directory.as_ref().map_or(0, |d| d.pin.version);
            if let Some(p) = pin.ok().filter(|p| p.version > have) {
                self.refresh_directory(store, report)?;
                self.apply_revocations(consumer, report)?;
                let have = self.directory.as_ref().map_or(0, |d| d.pin.version);
                if p.version > have {
                    let f = Finding::DirectoryRollback {
                        detail: format!(
                            "a checkpoint pins directory version {}, the store serves {have}",
                            p.version
                        ),
                    };
                    let msg = format!("{f:?}");
                    report.findings.push(f);
                    return Err(Error::Alarm(msg));
                }
            }
        }
        let entry = self
            .directory
            .as_ref()
            .and_then(|d| d.device(&entry.id))
            .cloned()
            .unwrap_or_else(|| entry.clone());
        let st = self.state.devices.get(device_hex).expect("known");
        if st.status != DeviceStatus::Active {
            return Ok(());
        }
        if let Some(rev) = entry.revoked {
            let head = st.head.as_ref().map(HeadState::head).transpose()?;
            if reaches_revocation(head.as_ref(), &rev) {
                // Records after the last valid seal never count.
                return Ok(());
            }
            let st = self.state.devices.get_mut(device_hex).expect("known");
            st.held.push(run.iter().map(frame_of).collect());
            return self.try_release_held(device_hex, &entry, consumer, report);
        }
        let head = st.head.as_ref().map(HeadState::head).transpose()?;
        let outcome = match self.apply_one(&entry, head.as_ref(), &run)? {
            Ok(o) => o,
            Err(reason) => {
                report.findings.push(Finding::Refused {
                    device: device_hex.to_string(),
                    at: pos3(&run[0].header()?.position()),
                    reason,
                });
                return Ok(());
            }
        };
        self.check_pins(&outcome.pins, report)?;
        self.deliver(device_hex, &entry, &run, &outcome, consumer, report)
    }

    /// For a revoked device: once its held batches reach the last valid
    /// seal, they are verified and handed over; a batch that breaks the
    /// stream means none of it counts.
    fn try_release_held(
        &mut self,
        device_hex: &str,
        entry: &inkluse_core::directory::DeviceEntry,
        consumer: &mut dyn Consumer,
        report: &mut SyncReport,
    ) -> Result<()> {
        let rev = entry.revoked.expect("held only for revoked devices");
        let st = self.state.devices.get(device_hex).expect("known");
        let mut head = st.head.as_ref().map(HeadState::head).transpose()?;
        let batches: Vec<Vec<Served>> = st
            .held
            .iter()
            .map(|b| b.iter().map(|f| served_of(f)).collect::<Result<_>>())
            .collect::<Result<_>>()?;
        let mut outcomes = Vec::new();
        for b in &batches {
            match self.apply_one(entry, head.as_ref(), b)? {
                Ok(o) => {
                    head = Some(o.head);
                    outcomes.push(o);
                }
                Err(_) => {
                    return self.nothing_counts(device_hex, entry, consumer, report);
                }
            }
            if outcomes.last().is_some_and(|o| o.cut_at_revocation) {
                break;
            }
        }
        if !reaches_revocation(head.as_ref(), &rev) {
            let st = self.state.devices.get_mut(device_hex).expect("known");
            st.held_head = head.as_ref().map(HeadState::of);
            return Ok(());
        }
        for (b, o) in batches.iter().zip(&outcomes) {
            self.check_pins(&o.pins, report)?;
            self.deliver(device_hex, entry, b, o, consumer, report)?;
        }
        let st = self.state.devices.get_mut(device_hex).expect("known");
        st.held.clear();
        st.held_head = None;
        Ok(())
    }

    fn nothing_counts(
        &mut self,
        device_hex: &str,
        entry: &inkluse_core::directory::DeviceEntry,
        consumer: &mut dyn Consumer,
        report: &mut SyncReport,
    ) -> Result<()> {
        report.findings.push(Finding::RevokedStreamCut {
            device: device_hex.to_string(),
        });
        consumer.retract(&entry.id, None).map_err(consumer_err)?;
        let st = self.state.devices.get_mut(device_hex).expect("known");
        *st = DeviceState {
            status: DeviceStatus::NothingCounts,
            revocation_seen: true,
            ..DeviceState::default()
        };
        Ok(())
    }

    fn apply_one(
        &self,
        entry: &inkluse_core::directory::DeviceEntry,
        head: Option<&Head>,
        run: &[Served],
    ) -> Result<std::result::Result<inkluse_core::stream::Outcome, String>> {
        let dir = self
            .directory
            .as_ref()
            .expect("a directory is verified first");
        let known: Vec<[u8; 128]> = self
            .state
            .directory_hashes
            .iter()
            .map(|h| h128(h))
            .collect::<Result<_>>()?;
        let redacted: Vec<(Position, [u8; 128])> = self
            .state
            .redacted
            .iter()
            .filter(|(d, _, _)| *d == hex(&entry.id))
            .map(|(_, p, h)| Ok((pos_of(*p), h128(h)?)))
            .collect::<Result<_>>()?;
        let listed = |g: u32| dir.lists_generation(g);
        let pin_known =
            |p: &Pin| p.version >= 1 && known.get(p.version as usize - 1) == Some(&p.body_hash);
        let is_redacted =
            |p: &Position, h: &[u8; 128]| redacted.iter().any(|(q, b)| q == p && b == h);
        let rules = Rules {
            tenant: self.tenant,
            device: entry.id,
            keys: entry.keys,
            signatures: READER_CHECK,
            generation_listed: &listed,
            pin_known: &pin_known,
            redacted: &is_redacted,
            revoked: entry.revoked,
        };
        let stored: Vec<Stored<'_>> = run.iter().map(Served::as_stored).collect();
        Ok(apply_batch(head, &stored, &rules).map_err(|e| e.to_string()))
    }

    fn check_pins(&mut self, pins: &[Pin], report: &mut SyncReport) -> Result<()> {
        let dir = self.directory.as_ref().expect("verified");
        let known: Vec<[u8; 128]> = self
            .state
            .directory_hashes
            .iter()
            .map(|h| h128(h))
            .collect::<Result<_>>()?;
        let floor = self.config.floor.map_or(0, |f| f.version);
        if let Err(e) = check_candidate(dir, floor, pins.iter().copied(), |v| {
            known.get((v as usize).checked_sub(1)?).copied()
        }) {
            let detail = e.to_string();
            let f = if detail.contains("fork") {
                Finding::DirectoryFork { detail }
            } else {
                Finding::DirectoryRollback { detail }
            };
            let msg = format!("{f:?}");
            report.findings.push(f);
            return Err(Error::Alarm(msg));
        }
        Ok(())
    }

    fn deliver(
        &mut self,
        device_hex: &str,
        entry: &inkluse_core::directory::DeviceEntry,
        run: &[Served],
        outcome: &inkluse_core::stream::Outcome,
        consumer: &mut dyn Consumer,
        report: &mut SyncReport,
    ) -> Result<()> {
        let class = class_of(outcome.head.sealed, outcome.head.signatures);
        let mut chain = None;
        for (acc, s) in outcome.records.iter().zip(run) {
            if acc.header.kind != Kind::Entry {
                continue;
            }
            let opened;
            let content = match (s, acc.redacted) {
                (_, true) | (Served::Tombstone(_), _) => EntryContent::Redacted,
                (Served::Record(rec), false) => {
                    opened = self.open(&entry.id, &acc.header, rec, &mut chain);
                    match &opened {
                        Opened::Plain(p) => EntryContent::Opened(p),
                        Opened::Unreadable => {
                            report.unreadable += 1;
                            EntryContent::Unreadable
                        }
                        Opened::NoKey => {
                            self.state.keyless.insert(acc.header.generation);
                            EntryContent::NoKey
                        }
                    }
                }
            };
            report.entries += 1;
            consumer
                .entry(&VerifiedEntry {
                    device: entry.id,
                    position: acc.header.position(),
                    rh: acc.rh,
                    content,
                    class,
                })
                .map_err(consumer_err)?;
        }
        if class == SealClass::Full {
            consumer
                .sealed(&entry.id, outcome.head.pos)
                .map_err(consumer_err)?;
        }
        let st = self.state.devices.get_mut(device_hex).expect("known");
        let hs = HeadState::of(&outcome.head);
        st.head = Some(hs.clone());
        st.checkpoints.push(hs);
        // The clocks follow the newest checkpoint in chain order.
        let last = outcome.records.len() - 1;
        if let Served::Record(r) = &run[last] {
            let m = Record::parse(r)?.checkpoint_msg()?;
            st.clock.checkpoint_wall_ms = Some(m.wall_time_ms);
            st.clock.checkpoint_generation = Some(outcome.head.pos.generation);
            st.clock.source_as_of_ms = m.raw.source_as_of_ms;
            st.clock.last_import = m.raw.last_import;
            st.clock.newest_is_seal = class == SealClass::Full;
        }
        st.clock.newest_seal_wall_ms = outcome.head.newest_seal_wall_ms;
        if outcome.cut_at_revocation {
            st.pending.clear();
            st.status = DeviceStatus::Active;
        }
        Ok(())
    }

    /// Compares the store's own heads with the verified ones.
    fn compare_heads(&self, store: &dyn Store, report: &mut SyncReport) -> Result<()> {
        let summary = store.tenant_summary()?;
        if (summary.redactions as usize) < self.state.redactions.len() {
            report.findings.push(Finding::RedactionWithheld {
                detail: format!(
                    "the store counts {} redactions; {} were verified",
                    summary.redactions,
                    self.state.redactions.len()
                ),
            });
        } else if summary.redactions as usize > self.state.redactions.len() {
            report.findings.push(Finding::RedactionWithheld {
                detail: format!(
                    "the store counts {} redactions but served {}",
                    summary.redactions,
                    self.state.redactions.len()
                ),
            });
        }
        for s in &summary.streams {
            let d = hex(&s.device);
            let Some(entry) = self.device_entry(&d) else {
                continue;
            };
            let st = self.state.devices.get(&d);
            if st.is_some_and(|s| s.status != DeviceStatus::Active) {
                continue;
            }
            let ours = st
                .and_then(|s| s.head.as_ref())
                .map(HeadState::head)
                .transpose()?;
            let theirs = s.head.and_then(|h| h.point());
            let detail = match (ours, theirs) {
                (None, None) => None,
                (Some(o), None) => Some(format!(
                    "the store reports no stream; verified through {:?}",
                    pos3(&o.pos)
                )),
                (None, Some(t)) => (entry.revoked.is_none()).then(|| {
                    format!(
                        "the store reports a head at {:?} it did not serve",
                        pos3(&t.pos)
                    )
                }),
                (Some(o), Some(t)) if t.pos < o.pos => Some(format!(
                    "the store's head {:?} is behind the verified {:?}",
                    pos3(&t.pos),
                    pos3(&o.pos)
                )),
                (Some(o), Some(t)) if t.pos == o.pos && t.t != o.t => Some(format!(
                    "the store's head at {:?} has another chain value",
                    pos3(&t.pos)
                )),
                (Some(o), Some(t)) if t.pos > o.pos && entry.revoked.is_none() => Some(format!(
                    "the store's head {:?} is ahead of what it served ({:?})",
                    pos3(&t.pos),
                    pos3(&o.pos)
                )),
                _ => None,
            };
            if let Some(detail) = detail {
                report
                    .findings
                    .push(Finding::HeadMismatch { device: d, detail });
            }
        }
        Ok(())
    }
}
