//! One device's stream: the batch and stream rules shared by the vault's
//! acceptance (§10.2) and the reader's verification (§10.3), as a pure
//! function from a verified head and a batch to the next head.

use crate::chain::{t_next, u_next};
use crate::directory::Revocation;
use crate::keys::{DeviceId, KeySet, TenantId, genesis};
use crate::record::{
    Body, Header, Kind, MAX_EPOCH_BYTES, Pin, Position, Record, TOMBSTONE_LEN, Tombstone, rh,
};
use crate::{Error, h2};

/// A record as a vault serves it: its bytes, or the tombstone of a redacted
/// entry.
#[derive(Clone, Copy, Debug)]
pub enum Stored<'a> {
    Record(&'a [u8]),
    Tombstone(&'a Tombstone),
}

/// A verified stream position. After a batch it is always a checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// Position of the last verified record.
    pub pos: Position,
    /// `t` through `pos.seq`.
    pub t: [u8; 128],
    /// `u` before this epoch: the epoch's `open.u_prev`.
    pub u_prev: [u8; 128],
    /// `rh` of the last verified record.
    pub last_rh: [u8; 128],
    /// Whether the epoch ended in a final checkpoint.
    pub is_final: bool,
    /// The last record is a seal whose three signatures were checked
    /// (`signatures` is `Full`): everything through it is class full.
    pub sealed: bool,
    /// Wall time of the last checkpoint, and of the newest seal so far whose
    /// three signatures were checked.
    pub wall_time_ms: i64,
    pub newest_seal_wall_ms: Option<i64>,
    /// Record bytes of the epoch through `pos.seq`, a tombstone counting as
    /// its 212 bytes (§4.4).
    pub epoch_bytes: u64,
    /// The signatures the batch that produced this head was checked with.
    pub signatures: SignatureCheck,
}

impl Head {
    /// `u` after this epoch; defined once the epoch is final.
    pub fn u_after(&self) -> Option<[u8; 128]> {
        self.is_final.then(|| u_next(&self.u_prev, &self.last_rh))
    }
}

/// Which signatures a judge checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureCheck {
    /// Every signature, all three of a seal (readers).
    Full,
    /// Only the Ed25519 signatures (the vault).
    Ed25519Only,
}

/// What the judge knows besides the batch.
pub struct Rules<'a> {
    pub tenant: TenantId,
    pub device: DeviceId,
    pub keys: KeySet,
    pub signatures: SignatureCheck,
    /// Whether the judge's directory lists generation `g`.
    pub generation_listed: &'a dyn Fn(u32) -> bool,
    /// Whether the judge holds the directory version a pin names, with that hash.
    pub pin_known: &'a dyn Fn(&Pin) -> bool,
    /// Whether a redaction statement names this entry `(position, H2(body))`;
    /// a tombstone anywhere else refuses the batch. The vault, which receives
    /// no tombstones, answers false.
    pub redacted: &'a dyn Fn(&Position, &[u8; 128]) -> bool,
    /// The device's revocation in the judge's directory, if any. The vault
    /// refuses every batch of a revoked device before applying the rules.
    pub revoked: Option<Revocation>,
}

/// One accepted record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub header: Header,
    pub rh: [u8; 128],
    /// Served as a tombstone, or named by a redaction statement.
    pub redacted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub head: Head,
    pub records: Vec<Accepted>,
    /// Records after a revoked device's last valid seal were left out.
    pub cut_at_revocation: bool,
    /// The directory pins of the batch's checkpoints, for the rollback check.
    pub pins: Vec<Pin>,
}

/// Applies a batch to the verified head (`None` before the device's first
/// batch) and returns the new head, or why the whole batch is refused.
pub fn apply_batch(
    head: Option<&Head>,
    batch: &[Stored<'_>],
    rules: &Rules<'_>,
) -> Result<Outcome, Error> {
    if batch.is_empty() {
        return Err(Error::Rule("empty batch"));
    }
    if rules.revoked == Some(Revocation::NoValidSeal) {
        return Err(Error::Rule(
            "revoked device with no valid seal: nothing counts",
        ));
    }

    // Parse every header; keep bodies for clear records.
    let mut items = Vec::with_capacity(batch.len());
    for s in batch {
        let (header, rec_hash, record, tombstone, len) = match s {
            Stored::Record(b) => {
                let r = Record::parse(b)?;
                (r.header, rh(b)?, Some(r), None, b.len() as u64)
            }
            Stored::Tombstone(t) => (
                t.parsed_header(),
                t.rh(),
                None,
                Some(*t),
                TOMBSTONE_LEN as u64,
            ),
        };
        if header.tenant != rules.tenant {
            return Err(Error::Rule("record names another tenant"));
        }
        if header.device != rules.device {
            return Err(Error::Rule("record names another device"));
        }
        items.push((header, rec_hash, record, tombstone, len));
    }
    let first = items[0].0;
    for (i, (h, ..)) in items.iter().enumerate() {
        if (h.generation, h.epoch) != (first.generation, first.epoch) {
            return Err(Error::Rule("a batch is one (gen, epoch)"));
        }
        if h.seq != first.seq + i as u32 {
            return Err(Error::Rule("sequence numbers are contiguous"));
        }
    }

    // Where the batch starts: a new epoch, or the continuation of the head's.
    let (mut t, u_prev, mut epoch_bytes) = if first.seq == 0 {
        let u_expected = match head {
            None => {
                if first.epoch != 0 || !(rules.generation_listed)(first.generation) {
                    return Err(Error::Rule(
                        "a device's first epoch is (g, 0) for a listed generation",
                    ));
                }
                genesis(&rules.tenant, &rules.device)
            }
            Some(h) => {
                let u = h
                    .u_after()
                    .ok_or(Error::Rule("the preceding epoch has no final checkpoint"))?;
                let next_epoch =
                    (first.generation, first.epoch) == (h.pos.generation, h.pos.epoch + 1);
                let next_gen = first.generation > h.pos.generation
                    && first.epoch == 0
                    && (rules.generation_listed)(first.generation);
                if !next_epoch && !next_gen {
                    return Err(Error::Rule(
                        "epoch boundary: not the next epoch or generation",
                    ));
                }
                u
            }
        };
        (None, u_expected, 0u64)
    } else {
        let h = head.ok_or(Error::Rule("a stream starts with an open"))?;
        if (h.pos.generation, h.pos.epoch) != (first.generation, first.epoch)
            || h.is_final
            || first.seq != h.pos.seq + 1
        {
            return Err(Error::Rule("batch does not continue the stored stream"));
        }
        (Some(h.t), h.u_prev, h.epoch_bytes)
    };
    let full = rules.signatures == SignatureCheck::Full;

    let mut records = Vec::with_capacity(items.len());
    let mut pins = Vec::new();
    let mut new_head = None;
    let mut newest_seal = head.and_then(|h| h.newest_seal_wall_ms);
    let mut cut = false;
    let n = items.len();
    for (i, (header, rec_hash, record, tombstone, len)) in items.into_iter().enumerate() {
        let pos = header.position();
        if let Some(Revocation::LastValidSeal {
            generation,
            epoch,
            seq,
            rh,
        }) = rules.revoked
        {
            let cut_pos = Position {
                generation,
                epoch,
                seq,
            };
            if pos > cut_pos {
                cut = true;
                break;
            }
            if pos == cut_pos && (header.kind != Kind::Seal || rec_hash != rh) {
                return Err(Error::Rule(
                    "revoked device's stream does not reach its last valid seal",
                ));
            }
        }
        epoch_bytes += len;
        if epoch_bytes > MAX_EPOCH_BYTES {
            return Err(Error::Rule("epoch above 64 MiB of record bytes"));
        }
        let t_before = t;
        t = Some(match t_before {
            None => rec_hash,
            Some(prev) => t_next(&prev, &rec_hash),
        });

        let redacted = match (&record, &tombstone) {
            (_, Some(ts)) => {
                if !(rules.redacted)(&pos, ts.body_hash()) {
                    return Err(Error::Rule("tombstone at a position no redaction names"));
                }
                true
            }
            (Some(r), None) => {
                if header.kind == Kind::Entry {
                    let Body::Entry { ciphertext } = r.body else {
                        unreachable!("kind entry has an entry body")
                    };
                    (rules.redacted)(&pos, &h2(ciphertext))
                } else {
                    false
                }
            }
            (None, None) => unreachable!(),
        };

        if let Some(r) = &record {
            if header.kind.is_clear() {
                r.verify_signatures(&rules.keys, !full)?;
            }
            match header.kind {
                Kind::Open => {
                    let m = r.open_msg()?;
                    if m.u_prev != u_prev {
                        return Err(Error::Rule(
                            "open u_prev is not the u after the preceding epoch",
                        ));
                    }
                    pins.push(m.directory);
                }
                Kind::Mark | Kind::Seal => {
                    let m = r.checkpoint_msg()?;
                    if Some(m.t_prev) != t_before {
                        return Err(Error::Rule("checkpoint t_prev does not match the chain"));
                    }
                    if m.u_prev != u_prev {
                        return Err(Error::Rule("checkpoint u_prev is not the epoch's"));
                    }
                    if m.is_final && i + 1 != n {
                        return Err(Error::Rule("records follow a final checkpoint"));
                    }
                    if !(rules.pin_known)(&m.directory) {
                        return Err(Error::Rule(
                            "a checkpoint pins a directory the judge does not hold",
                        ));
                    }
                    pins.push(m.directory);
                    let sealed = header.kind == Kind::Seal && full;
                    if sealed {
                        newest_seal = Some(m.wall_time_ms);
                    }
                    new_head = Some((i, m.is_final, sealed, m.wall_time_ms, epoch_bytes));
                }
                Kind::Entry => {}
            }
        }
        records.push(Accepted {
            header,
            rh: rec_hash,
            redacted,
        });
    }

    let last = records
        .last()
        .ok_or(Error::Rule("nothing of the batch counts"))?;
    let Some((idx, is_final, sealed, wall, epoch_bytes)) =
        new_head.filter(|(i, ..)| *i + 1 == records.len())
    else {
        return Err(Error::Rule("a batch ends in a mark or seal"));
    };
    debug_assert_eq!(idx + 1, records.len());
    Ok(Outcome {
        head: Head {
            pos: last.header.position(),
            t: t.expect("at least one record"),
            u_prev,
            last_rh: last.rh,
            is_final,
            sealed,
            wall_time_ms: wall,
            newest_seal_wall_ms: newest_seal,
            epoch_bytes,
            signatures: rules.signatures,
        },
        records,
        cut_at_revocation: cut,
        pins,
    })
}

/// Whether a revoked device's verified head stands exactly at its last valid
/// seal; until it does, nothing of the stream counts (§9.3).
pub fn reaches_revocation(head: Option<&Head>, revoked: &Revocation) -> bool {
    match (head, revoked) {
        (
            Some(h),
            Revocation::LastValidSeal {
                generation,
                epoch,
                seq,
                rh,
            },
        ) => {
            h.pos
                == Position {
                    generation: *generation,
                    epoch: *epoch,
                    seq: *seq,
                }
                && h.last_rh == *rh
        }
        _ => false,
    }
}
