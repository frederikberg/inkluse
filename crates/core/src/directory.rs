//! The directory: verification against the owner anchor, the version chain,
//! and the reader's choice of directory (spec/format.md §9.3, §10.3).

use std::collections::{BTreeMap, BTreeSet};

use crate::keys::{DeviceId, KeySet, OwnerAnchor, tenant_id};
use crate::proto::{self, DeviceStatus, GenerationStatus};
use crate::record::{Pin, hash128};
use crate::statement::{DIRECTORY, pin_of, verify_statement};
use crate::{Error, decode_canonical};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revocation {
    /// The device's stream counts up to and including this seal.
    LastValidSeal {
        generation: u32,
        epoch: u32,
        seq: u32,
        rh: [u8; 128],
    },
    /// None of the device's stream counts.
    NoValidSeal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceEntry {
    pub id: DeviceId,
    pub role: proto::Role,
    pub keys: KeySet,
    /// Judges judge this device's clocks (§9.3).
    pub watched: bool,
    /// `None` while the device is active.
    pub revoked: Option<Revocation>,
    pub enrolled_at_ms: i64,
}

/// A directory version whose owner keys yield the anchor and whose triple
/// signature and contents verified.
#[derive(Clone, Debug)]
pub struct VerifiedDirectory {
    pub pin: Pin,
    pub owner: KeySet,
    /// `(number, active)`, in the order listed.
    pub generations: Vec<(u32, bool)>,
    pub devices: Vec<DeviceEntry>,
    pub issued_at_ms: i64,
    /// `H2` of the previous version's body; `None` in version 1.
    pub prev_hash: Option<[u8; 128]>,
}

impl VerifiedDirectory {
    /// Verifies `st` as the directory of the tenant anchored at `oa`.
    pub fn verify(st: &proto::Statement, oa: &OwnerAnchor) -> Result<Self, Error> {
        if st.statement_class != DIRECTORY {
            return Err(Error::Rule("not a directory statement"));
        }
        let body: proto::Directory =
            decode_canonical(st.body.as_ref(), "directory body is not canonical protobuf")?;
        let owner = KeySet::from_proto(
            body.owner
                .as_ref()
                .ok_or(Error::Malformed("directory without owner keys"))?,
        )?;
        if owner.owner_anchor() != *oa {
            return Err(Error::Rule(
                "directory owner keys do not yield the owner anchor",
            ));
        }
        verify_statement(st, &owner, &tenant_id(oa), false)?;

        let mut numbers = BTreeSet::new();
        let mut generations = Vec::new();
        for g in &body.generations {
            let active = match GenerationStatus::try_from(g.status) {
                Ok(GenerationStatus::Active) => true,
                Ok(GenerationStatus::Retired) => false,
                _ => return Err(Error::Malformed("generation status")),
            };
            if g.number == 0 || !numbers.insert(g.number) {
                return Err(Error::Rule("generation numbers start at 1 and are unique"));
            }
            generations.push((g.number, active));
        }
        if generations.iter().filter(|(_, a)| *a).count() != 1 {
            return Err(Error::Rule("exactly one generation is active"));
        }

        let mut ids = BTreeSet::new();
        let mut devices = Vec::new();
        for d in &body.devices {
            let keys = KeySet::from_proto(
                d.keys
                    .as_ref()
                    .ok_or(Error::Malformed("device without keys"))?,
            )?;
            let id: DeviceId =
                d.id.as_ref()
                    .try_into()
                    .map_err(|_| Error::Malformed("device id is not 16 bytes"))?;
            if keys.device_id() != id {
                return Err(Error::Rule("device id does not follow from its keys"));
            }
            if !ids.insert(id) {
                return Err(Error::Rule("device ids are unique"));
            }
            let revoked = match (DeviceStatus::try_from(d.status), &d.revoked_at) {
                (Ok(DeviceStatus::Active), None) => None,
                (Ok(DeviceStatus::Revoked), Some(r)) => Some(match r {
                    proto::device::RevokedAt::LastValidSeal(s) => Revocation::LastValidSeal {
                        generation: s.r#gen,
                        epoch: s.epoch,
                        seq: s.seq,
                        rh: hash128(&s.record_hash, "revocation rh is not 128 bytes")?,
                    },
                    proto::device::RevokedAt::NoValidSeal(true) => Revocation::NoValidSeal,
                    proto::device::RevokedAt::NoValidSeal(false) => {
                        return Err(Error::Malformed("no_valid_seal must be true when set"));
                    }
                }),
                _ => {
                    return Err(Error::Malformed(
                        "device status and revocation do not agree",
                    ));
                }
            };
            let role = match proto::Role::try_from(d.role) {
                Ok(r @ proto::Role::Importer) => r,
                _ => return Err(Error::Malformed("device role")),
            };
            devices.push(DeviceEntry {
                id,
                role,
                keys,
                watched: d.watched,
                revoked,
                enrolled_at_ms: d.enrolled_at_ms,
            });
        }

        let prev_hash = match (st.version, body.prev_hash.len()) {
            (1, 0) => None,
            (1, _) => return Err(Error::Rule("version 1 has no previous hash")),
            (_, _) => Some(hash128(&body.prev_hash, "previous hash is not 128 bytes")?),
        };

        Ok(VerifiedDirectory {
            pin: pin_of(st),
            owner,
            generations,
            devices,
            issued_at_ms: body.issued_at_ms,
            prev_hash,
        })
    }

    pub fn device(&self, id: &DeviceId) -> Option<&DeviceEntry> {
        self.devices.iter().find(|d| d.id == *id)
    }

    pub fn lists_generation(&self, g: u32) -> bool {
        self.generations.iter().any(|(n, _)| *n == g)
    }

    pub fn active_generation(&self) -> u32 {
        self.generations
            .iter()
            .find(|(_, a)| *a)
            .map(|(n, _)| *n)
            .expect("verified: one generation is active")
    }

    /// Checks that `next` is the version after `self`: version step 1, its
    /// `prev_hash` is our body hash, and no device or generation was removed.
    pub fn check_successor(&self, next: &VerifiedDirectory) -> Result<(), Error> {
        if next.pin.version != self.pin.version + 1 {
            return Err(Error::Rule("directory versions grow by exactly 1"));
        }
        if next.prev_hash != Some(self.pin.body_hash) {
            return Err(Error::Rule("directory previous hash does not match"));
        }
        if self.devices.iter().any(|d| next.device(&d.id).is_none())
            || self
                .generations
                .iter()
                .any(|(g, _)| !next.lists_generation(*g))
        {
            return Err(Error::Rule("directory entries are never removed"));
        }
        Ok(())
    }
}

/// Notes when `d`, the next version of a chain read from version 1, retires
/// a generation for the first time: its `issued_at_ms` (§6.3, a device
/// behind a rotation). Generations already noted keep their time.
pub fn note_retirements(retired: &mut BTreeMap<u32, i64>, d: &VerifiedDirectory) {
    for (g, active) in &d.generations {
        if !active {
            retired.entry(*g).or_insert(d.issued_at_ms);
        }
    }
}

/// Verifies a run of consecutive directory versions, oldest first.
pub fn verify_chain(
    versions: &[proto::Statement],
    oa: &OwnerAnchor,
) -> Result<Vec<VerifiedDirectory>, Error> {
    let mut out: Vec<VerifiedDirectory> = Vec::with_capacity(versions.len());
    for st in versions {
        let d = VerifiedDirectory::verify(st, oa)?;
        if let Some(prev) = out.last() {
            prev.check_successor(&d)?;
        }
        out.push(d);
    }
    Ok(out)
}

/// The reader's rollback and fork check (§10.3) for a verified candidate at
/// or above `floor`. `counted_pins` are the pins of checkpoints valid under
/// the candidate (the caller leaves out those a revocation excludes);
/// `known` answers the body hash of a directory version the reader holds.
pub fn check_candidate(
    candidate: &VerifiedDirectory,
    floor: u64,
    counted_pins: impl IntoIterator<Item = Pin>,
    known: impl Fn(u64) -> Option<[u8; 128]>,
) -> Result<(), Error> {
    if candidate.pin.version < floor {
        return Err(Error::Rule("directory below the reader's floor"));
    }
    for p in counted_pins {
        if p.version > candidate.pin.version {
            return Err(Error::Rule("rollback: a checkpoint pins a newer directory"));
        }
        let hash = if p.version == candidate.pin.version {
            Some(candidate.pin.body_hash)
        } else {
            known(p.version)
        };
        if hash.is_some_and(|h| h != p.body_hash) {
            return Err(Error::Rule(
                "fork: a checkpoint pins another directory of that version",
            ));
        }
    }
    Ok(())
}
