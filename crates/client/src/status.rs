//! The keyless status check (spec/format.md §6.3, §10.3) and its memory.
//!
//! Configured with the owner anchor (`inkluse-anchor-1` text form) and the
//! judge's thresholds, it verifies the directory chain, the newest mark and
//! seal of every stream and judges both clocks of every watched device, with
//! no reader key. Its [`Memory`] holds what it verified before, all of it
//! public: the highest directory pin, each device's newest seal position and
//! the id of every file the store listed. A store that serves less than the
//! memory holds is an alarm.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use inkluse_core::directory::{Revocation, VerifiedDirectory, check_candidate, note_retirements};
use inkluse_core::keys::{DeviceId, OwnerAnchor, tenant_id};
use inkluse_core::record::{Kind, Pin, Position, Record};
use inkluse_core::statement::{REDACTION, redaction_number, verify_statement};
use inkluse_core::stream::SignatureCheck;
use inkluse_core::text::{TextKind, b64url_decode, b64url_encode, decode, hex_decode, hex_encode};
use serde::{Deserialize, Serialize};

use crate::clocks::{DeviceClock, Health, Level, SealClass, Thresholds, Verdict, class_of, judge};
use crate::directory::{current_version, fetch_versions};
use crate::error::{Error, Result};
use crate::store::folder::{decode_redaction, decode_statement};
use crate::store::{BlobId, Store};

/// The status check verifies all three signatures of a seal.
const STATUS_CHECK: SignatureCheck = SignatureCheck::Full;

/// Redactions counted in the status are those of the last seven days.
pub const RECENT_REDACTION_MS: i64 = 7 * 86_400_000;

const MEMORY_FORMAT: &str = "inkluse-memory-1";

/// Files gone that an alarm names by id; the count names them all.
const GONE_NAMED: usize = 10;

pub struct StatusConfig {
    pub owner_anchor: OwnerAnchor,
    pub thresholds: Thresholds,
    /// Blob ids asked for per request.
    pub page_size: u32,
}

impl StatusConfig {
    /// The owner anchor from its text form `inkluse-anchor-1.<…>.<…>`.
    pub fn anchor_from_text(text: &str) -> Result<OwnerAnchor> {
        decode(TextKind::OwnerAnchor, text.trim())?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Protocol("owner anchor is not 64 bytes".into()))
    }
}

/// What a client remembers of an archive without a key (§10.3). The file is
/// JSON:
///
/// ```json
/// {"format": "inkluse-memory-1", "owner_anchor": "<128 hex>",
///  "directory": {"version": 7, "body_hash": "<base64url>"},
///  "seals": {"<device hex>": [gen, epoch, seq]},
///  "blobs": "<base64url>"}
/// ```
///
/// `blobs` is every remembered blob id, 16 bytes each in ascending order,
/// as one base64url string: about 22 characters a file. A memory without it
/// remembers no file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Memory {
    format: String,
    owner_anchor: String,
    directory: Option<RememberedPin>,
    seals: BTreeMap<String, [u32; 3]>,
    #[serde(default, with = "blob_set")]
    blobs: BTreeSet<BlobId>,
}

/// A set of blob ids as one base64url string of the ids in order.
mod blob_set {
    use std::collections::BTreeSet;

    use inkluse_core::text::{b64url_decode, b64url_encode};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    use crate::store::BlobId;

    pub fn serialize<S: Serializer>(set: &BTreeSet<BlobId>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64url_encode(
            &set.iter().flatten().copied().collect::<Vec<u8>>(),
        ))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeSet<BlobId>, D::Error> {
        let bytes = b64url_decode(&String::deserialize(d)?)
            .map_err(|_| D::Error::custom("blobs is not base64url"))?;
        if bytes.len() % 16 != 0 {
            return Err(D::Error::custom("blobs is not a list of 16-byte ids"));
        }
        Ok(bytes
            .chunks_exact(16)
            .map(|c| c.try_into().expect("16 bytes"))
            .collect())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RememberedPin {
    version: u64,
    body_hash: String,
}

/// A store that serves less than the memory holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MemoryAlarm {
    /// The store's directory is below the highest version verified before.
    DirectoryBelow { remembered: u64, served: u64 },
    /// The store's directory at a remembered version has another hash.
    DirectoryOtherHash { version: u64 },
    /// A device's stream ends, or its newest seal lies, below the seal
    /// remembered for it.
    StreamCut {
        device: String,
        remembered_seal: [u32; 3],
        served_seal: Option<[u32; 3]>,
    },
    /// A revocation names a last valid seal below the one remembered.
    RevocationBelowSeal {
        device: String,
        remembered_seal: [u32; 3],
        revoked_at: Option<[u32; 3]>,
    },
    /// Files the store listed before are no longer listed, and no verified
    /// redaction names them: `count` of them, the first few by id.
    BlobsGone { count: usize, blobs: Vec<String> },
}

fn pos3(p: &Position) -> [u32; 3] {
    [p.generation, p.epoch, p.seq]
}

impl Memory {
    /// An empty memory of the archive anchored at `oa`.
    pub fn new(oa: &OwnerAnchor) -> Self {
        Memory {
            format: MEMORY_FORMAT.into(),
            owner_anchor: hex_encode(oa),
            directory: None,
            seals: BTreeMap::new(),
            blobs: BTreeSet::new(),
        }
    }

    /// The memory at `path`, or an empty one if there is none yet.
    pub fn load(path: &Path, oa: &OwnerAnchor) -> Result<Self> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Memory::new(oa)),
            Err(e) => return Err(Error::io(path, e)),
        };
        let m: Memory = serde_json::from_slice(&bytes)
            .map_err(|e| Error::Protocol(format!("{}: {e}", path.display())))?;
        if m.format != MEMORY_FORMAT {
            return Err(Error::Protocol(format!(
                "{}: format {} is not {MEMORY_FORMAT}",
                path.display(),
                m.format
            )));
        }
        if m.owner_anchor != hex_encode(oa) {
            return Err(Error::Protocol(format!(
                "{} is the memory of another archive",
                path.display()
            )));
        }
        Ok(m)
    }

    /// Writes the memory to `path`, replacing it atomically.
    pub fn save(&self, path: &Path) -> Result<()> {
        let dir = path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
        let tmp = path.with_extension("tmp");
        let bytes = serde_json::to_vec_pretty(self).expect("serializable");
        std::fs::write(&tmp, bytes).map_err(|e| Error::io(&tmp, e))?;
        std::fs::rename(&tmp, path).map_err(|e| Error::io(path, e))
    }

    /// The highest directory pin verified.
    pub fn directory(&self) -> Option<Pin> {
        let d = self.directory.as_ref()?;
        Some(Pin {
            version: d.version,
            body_hash: b64url_decode(&d.body_hash).ok()?.try_into().ok()?,
        })
    }

    /// The newest seal verified of `device`.
    pub fn seal(&self, device: &DeviceId) -> Option<Position> {
        self.seals.get(&hex_encode(device)).map(|p| Position {
            generation: p[0],
            epoch: p[1],
            seq: p[2],
        })
    }

    /// Raises the remembered directory to `pin` if it is higher.
    pub fn remember_directory(&mut self, pin: &Pin) {
        if self.directory().is_none_or(|d| pin.version > d.version) {
            self.directory = Some(RememberedPin {
                version: pin.version,
                body_hash: b64url_encode(&pin.body_hash),
            });
        }
    }

    /// Raises the remembered seal of `device` to `at` if it is later.
    pub fn remember_seal(&mut self, device: &DeviceId, at: Position) {
        if self.seal(device).is_none_or(|p| at > p) {
            self.seals.insert(hex_encode(device), pos3(&at));
        }
    }

    /// How many files are remembered.
    pub fn blob_count(&self) -> usize {
        self.blobs.len()
    }

    /// The alarm a store listing `listed` raises: a remembered file that is
    /// not listed, unless a verified redaction names it (`redacted`).
    fn check_blobs(
        &self,
        listed: &BTreeSet<BlobId>,
        redacted: &BTreeSet<BlobId>,
    ) -> Option<MemoryAlarm> {
        let gone: Vec<&BlobId> = self
            .blobs
            .iter()
            .filter(|id| !listed.contains(*id) && !redacted.contains(*id))
            .collect();
        (!gone.is_empty()).then(|| MemoryAlarm::BlobsGone {
            count: gone.len(),
            blobs: gone
                .iter()
                .take(GONE_NAMED)
                .map(|id| hex_encode(*id))
                .collect(),
        })
    }

    /// Adds the files listed now and forgets those a verified redaction
    /// removed; a file gone otherwise stays remembered.
    fn remember_blobs(&mut self, listed: &BTreeSet<BlobId>, redacted: &BTreeSet<BlobId>) {
        self.blobs.extend(listed);
        self.blobs.retain(|id| !redacted.contains(id));
    }

    /// The alarm a verified directory chain from version 1 raises against
    /// the memory, if any.
    pub fn check_chain(&self, chain: &[VerifiedDirectory]) -> Option<MemoryAlarm> {
        let m = self.directory()?;
        let served = chain.last().map_or(0, |d| d.pin.version);
        if served < m.version {
            return Some(MemoryAlarm::DirectoryBelow {
                remembered: m.version,
                served,
            });
        }
        (chain[m.version as usize - 1].pin != m)
            .then_some(MemoryAlarm::DirectoryOtherHash { version: m.version })
    }

    /// The floor a reader with a read key pinned at `floor` reads with: the
    /// higher of that pin and the memory, so a read key keeps working while
    /// the device list grows. Refuses a read key that names another device
    /// list at the version the memory holds: one of the two is forked.
    pub fn reader_floor(&self, floor: Option<&Pin>) -> Result<Option<Pin>> {
        let Some(m) = self.directory() else {
            return Ok(floor.copied());
        };
        match floor {
            Some(f) if f.version == m.version && f.body_hash != m.body_hash => {
                Err(Error::Alarm(format!(
                    "the read key names another device list at version {} than this computer                      verified: one of the two is forked",
                    m.version
                )))
            }
            Some(f) if f.version > m.version => Ok(Some(*f)),
            _ => Ok(Some(m)),
        }
    }

    /// The alarms a device's served stream raises: `seal` is its newest
    /// verified seal, `end` its stored head's last position.
    fn check_stream(
        &self,
        device: &DeviceId,
        seal: Option<Position>,
        end: Option<Position>,
        revoked: Option<&Revocation>,
    ) -> Vec<MemoryAlarm> {
        let Some(r) = self.seal(device) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if seal.is_none_or(|s| s < r) || end.is_none_or(|e| e < r) {
            out.push(MemoryAlarm::StreamCut {
                device: hex_encode(device),
                remembered_seal: pos3(&r),
                served_seal: seal.as_ref().map(pos3),
            });
        }
        let revoked_at = match revoked {
            None => return out,
            Some(Revocation::NoValidSeal) => None,
            Some(Revocation::LastValidSeal {
                generation,
                epoch,
                seq,
                ..
            }) => Some(Position {
                generation: *generation,
                epoch: *epoch,
                seq: *seq,
            }),
        };
        if revoked_at.is_none_or(|a| a < r) {
            out.push(MemoryAlarm::RevocationBelowSeal {
                device: hex_encode(device),
                remembered_seal: pos3(&r),
                revoked_at: revoked_at.as_ref().map(pos3),
            });
        }
        out
    }

    pub fn owner_anchor(&self) -> Result<OwnerAnchor> {
        hex_decode(&self.owner_anchor)?
            .try_into()
            .map_err(|_| Error::Protocol("memory: owner anchor is not 64 bytes".into()))
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DeviceStatus {
    pub device: String,
    pub watched: bool,
    pub revoked: bool,
    pub newest_checkpoint: Option<[u32; 3]>,
    pub newest_seal: Option<[u32; 3]>,
    pub clock: DeviceClock,
    pub verdict: Verdict,
}

#[derive(Clone, Debug, Serialize)]
pub struct StatusReport {
    pub directory_version: u64,
    /// Complete files the store lists.
    pub blobs: u64,
    pub redactions: u64,
    pub redactions_last_7_days: u64,
    /// Anything that did not verify or that the store contradicts.
    pub findings: Vec<String>,
    /// What the store serves below the memory.
    pub alarms: Vec<MemoryAlarm>,
    pub devices: Vec<DeviceStatus>,
}

/// The worst outcome, for exit codes; later is worse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    /// A clock of a watched device is past the warning threshold.
    Warning,
    /// A clock of a watched device is past the alarm threshold.
    Stale,
    /// A watched device's last run failed.
    Failed,
    /// A watched device writes on in a key generation the device list
    /// retired: a read key from before that rotation reads what it writes.
    BehindRotation,
    /// Something did not verify, or a signed time lies in the future.
    Unverified,
    /// The device list or a stream went backwards against the memory, or a
    /// file it listed is gone.
    Rollback,
}

impl StatusReport {
    pub fn outcome(&self) -> Outcome {
        let mut worst = if !self.alarms.is_empty() {
            Outcome::Rollback
        } else if !self.findings.is_empty() {
            Outcome::Unverified
        } else {
            Outcome::Ok
        };
        for d in &self.devices {
            let o = match d.verdict.health {
                Health::NotJudged => Outcome::Ok,
                Health::Unverified => Outcome::Unverified,
                Health::Judged {
                    behind_rotation: true,
                    ..
                } => Outcome::BehindRotation,
                Health::Judged { failed: true, .. } => Outcome::Failed,
                Health::Judged {
                    device,
                    source,
                    seal,
                    ..
                } => match device.max(source).max(seal) {
                    Level::Alarm => Outcome::Stale,
                    Level::Warning => Outcome::Warning,
                    Level::Fresh => Outcome::Ok,
                },
            };
            worst = worst.max(o);
        }
        worst
    }
}

/// Runs the keyless status check against a store, judges against the
/// memory and raises it by what verified.
pub fn status(
    store: &dyn Store,
    config: &StatusConfig,
    memory: &mut Memory,
    now_ms: i64,
) -> Result<StatusReport> {
    let oa = &config.owner_anchor;
    if memory.owner_anchor()? != *oa {
        return Err(Error::Protocol(
            "the memory belongs to another archive".into(),
        ));
    }
    let mut findings = Vec::new();
    let mut alarms = Vec::new();
    let latest = match current_version(store)? {
        Some(v) => v,
        None => match memory.directory() {
            Some(m) => {
                return Ok(StatusReport {
                    directory_version: 0,
                    blobs: 0,
                    redactions: 0,
                    redactions_last_7_days: 0,
                    findings,
                    alarms: vec![MemoryAlarm::DirectoryBelow {
                        remembered: m.version,
                        served: 0,
                    }],
                    devices: Vec::new(),
                });
            }
            None => return Err(Error::Alarm("the store lists no directory".into())),
        },
    };
    let chain: Vec<VerifiedDirectory> = fetch_versions(store, oa, None, 0, latest)?
        .into_iter()
        .map(|(d, _)| d)
        .collect();
    let directory_alarm = memory.check_chain(&chain);
    alarms.extend(directory_alarm.clone());
    let dir = chain.last().expect("latest ≥ 1");
    let mut retired = BTreeMap::new();
    for d in &chain {
        note_retirements(&mut retired, d);
    }
    let known: Vec<[u8; 128]> = chain.iter().map(|d| d.pin.body_hash).collect();
    let floor = memory.directory().map_or(0, |p| p.version.min(latest));

    // Listed before the redactions are read: a file that a redaction stored
    // in between removes is then still listed, never missing unexcused.
    let listed = store.blob_ids(config.page_size)?;

    // Redactions: contiguous, verified, counted by their wall time; the files
    // they name are excused from the memory.
    let mut redacted: BTreeSet<BlobId> = BTreeSet::new();
    let mut numbers: Vec<u64> = store
        .list_statements(REDACTION)?
        .iter()
        .filter_map(|s| redaction_number(&s.name))
        .collect();
    numbers.sort_unstable();
    if numbers.iter().enumerate().any(|(i, n)| *n != i as u64 + 1) {
        findings.push(format!("redaction numbers are not contiguous: {numbers:?}"));
    }
    let mut recent = 0;
    for n in &numbers {
        let Some(bytes) = store.get_statement(REDACTION, &n.to_string(), Some(1))? else {
            findings.push(format!("redaction {n} is listed but not served"));
            continue;
        };
        let st = decode_statement(&bytes)?;
        if verify_statement(&st, &dir.owner, &tenant_id(oa), false).is_err() {
            findings.push(format!("redaction {n} does not verify"));
            continue;
        }
        let body = decode_redaction(&st)?;
        redacted.extend(
            body.blob_ids
                .iter()
                .filter_map(|b| BlobId::try_from(b.as_ref()).ok()),
        );
        if now_ms - body.wall_time_ms <= RECENT_REDACTION_MS {
            recent += 1;
        }
    }
    alarms.extend(memory.check_blobs(&listed, &redacted));

    let summary = store.tenant_summary()?;
    let mut devices = Vec::new();
    let mut seen_seals: Vec<(DeviceId, Position)> = Vec::new();
    for d in &dir.devices {
        let stream = summary.streams.iter().find(|s| s.device == d.id);
        let mut clock = DeviceClock::default();
        let mut newest: Option<Position> = None;
        let mut newest_seal: Option<Position> = None;
        let mut pins = Vec::new();
        for (record, kind) in [
            (stream.and_then(|s| s.newest_mark.as_ref()), Kind::Mark),
            (stream.and_then(|s| s.newest_seal.as_ref()), Kind::Seal),
        ] {
            let Some(record) = record else { continue };
            let checked = Record::parse(record).and_then(|r| {
                if r.header.kind != kind
                    || r.header.device != d.id
                    || r.header.tenant != tenant_id(oa)
                {
                    return Err(inkluse_core::Error::Rule("not this stream's checkpoint"));
                }
                r.verify_signatures(&d.keys, STATUS_CHECK == SignatureCheck::Ed25519Only)?;
                Ok((r.header.position(), r.checkpoint_msg()?))
            });
            let (pos, m) = match checked {
                Ok(x) => x,
                Err(e) => {
                    findings.push(format!(
                        "device {}: the newest {kind:?} does not verify: {e}",
                        hex_encode(&d.id)
                    ));
                    continue;
                }
            };
            pins.push(m.directory);
            if kind == Kind::Seal {
                clock.newest_seal_wall_ms = Some(m.wall_time_ms);
                newest_seal = Some(pos);
            }
            if newest.is_none_or(|n| pos > n) {
                newest = Some(pos);
                clock.checkpoint_wall_ms = Some(m.wall_time_ms);
                clock.checkpoint_generation = Some(pos.generation);
                clock.source_as_of_ms = m.raw.source_as_of_ms;
                clock.last_import = m.raw.last_import;
                clock.newest_is_seal =
                    class_of(kind == Kind::Seal, STATUS_CHECK) == SealClass::Full;
            }
        }
        if d.revoked.is_none() {
            if let Err(e) = check_candidate(dir, floor, pins, |v| {
                known.get((v as usize).checked_sub(1)?).copied()
            }) {
                findings.push(format!("device {}: {e}", hex_encode(&d.id)));
            }
        }
        let end = stream.and_then(|s| s.head).and_then(|h| h.last_position());
        alarms.extend(memory.check_stream(&d.id, newest_seal, end, d.revoked.as_ref()));
        if let Some(s) = newest_seal {
            seen_seals.push((d.id, s));
        }
        devices.push(DeviceStatus {
            device: hex_encode(&d.id),
            watched: d.watched,
            revoked: d.revoked.is_some(),
            newest_checkpoint: newest.as_ref().map(pos3),
            newest_seal: newest_seal.as_ref().map(pos3),
            clock,
            verdict: judge(&clock, d, &retired, &config.thresholds, now_ms),
        });
    }

    // The memory only rises, and never to a directory that contradicts it.
    if directory_alarm.is_none() {
        memory.remember_directory(&dir.pin);
    }
    for (d, s) in seen_seals {
        memory.remember_seal(&d, s);
    }
    memory.remember_blobs(&listed, &redacted);
    Ok(StatusReport {
        directory_version: latest,
        blobs: listed.len() as u64,
        redactions: numbers.len() as u64,
        redactions_last_7_days: recent,
        findings,
        alarms,
        devices,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(version: u64, h: u8) -> Pin {
        Pin {
            version,
            body_hash: [h; 128],
        }
    }

    #[test]
    fn the_memory_keeps_file_ids_compactly_and_reads_one_without_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("memory.json");
        let mut m = Memory::new(&[1; 64]);
        let listed: BTreeSet<BlobId> = [[2; 16], [1; 16]].into();
        m.remember_blobs(&listed, &BTreeSet::new());
        m.save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains(&format!(
                "\"blobs\": \"{}\"",
                b64url_encode(&[[1u8; 16], [2; 16]].concat())
            )),
            "{text}"
        );
        assert_eq!(Memory::load(&path, &[1; 64]).unwrap(), m);
        // A memory written before files were remembered remembers none.
        let mut without: serde_json::Value = serde_json::from_str(&text).unwrap();
        without.as_object_mut().unwrap().remove("blobs");
        std::fs::write(&path, without.to_string()).unwrap();
        assert_eq!(
            Memory::load(&path, &[1; 64]).unwrap().blob_count(),
            0,
            "{without}"
        );
        // A file gone and named by no redaction is the alarm; a redacted one is forgotten.
        let alarm = m.check_blobs(&[[2; 16]].into(), &BTreeSet::new());
        assert_eq!(
            alarm,
            Some(MemoryAlarm::BlobsGone {
                count: 1,
                blobs: vec![hex_encode(&[1u8; 16])]
            })
        );
        assert_eq!(m.check_blobs(&[[2; 16]].into(), &[[1; 16]].into()), None);
        m.remember_blobs(&[[2; 16]].into(), &[[1; 16]].into());
        assert_eq!(m.blob_count(), 1);
    }

    #[test]
    fn the_memory_is_the_floor_and_a_read_key_only_raises_it() {
        let mut m = Memory::new(&[1; 64]);
        assert_eq!(m.reader_floor(Some(&pin(2, 2))).unwrap(), Some(pin(2, 2)));
        assert_eq!(m.reader_floor(None).unwrap(), None);
        m.remember_directory(&pin(3, 3));
        // a read key issued before the device list grew reads at the memory
        assert_eq!(m.reader_floor(Some(&pin(2, 2))).unwrap(), Some(pin(3, 3)));
        assert_eq!(m.reader_floor(None).unwrap(), Some(pin(3, 3)));
        assert_eq!(m.reader_floor(Some(&pin(5, 5))).unwrap(), Some(pin(5, 5)));
        assert_eq!(m.reader_floor(Some(&pin(3, 3))).unwrap(), Some(pin(3, 3)));
        // another list at the version the memory holds is a fork
        assert!(matches!(
            m.reader_floor(Some(&pin(3, 9))),
            Err(Error::Alarm(_))
        ));
    }
}
