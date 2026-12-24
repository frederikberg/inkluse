//! The writer's state rules and the writer rule (spec/format.md §4.4, §6.3,
//! §10.1) without I/O.
//!
//! The writer's position is recomputed from its outbox, never stored beside
//! it. Each method returns a finished record and advances the in-memory
//! position; the caller appends it to the outbox and syncs it to disk before
//! uploading it, and if that fails, drops the [`Writer`] and builds a new one
//! from the outbox.

use prost::Message;

use crate::Error;
use crate::chain::{ChainKey, EpochKey, t_next, u_next};
use crate::entry::seal_entry;
use crate::keys::{DeviceId, ReaderKey, TenantId, genesis};
use crate::proto::{self, ImportResult};
use crate::record::{
    ENTRY_OVERHEAD, HEADER_LEN, Header, Kind, MAX_MSG, MAX_SEQ, Pin, Position, Record, build_clear,
    rh,
};
use crate::sig::{Signer, TRIPLE_LEN};

/// Per-epoch maxima a writer respects. The byte limit is checked by every
/// judge; the hour only by the writer, on its own clock.
pub use crate::record::MAX_EPOCH_BYTES;
pub const MAX_EPOCH_MS: i64 = 3600 * 1000;
/// Room kept in every epoch for its final checkpoint.
const FINAL_RESERVE: u64 = (HEADER_LEN + 4 + MAX_MSG + TRIPLE_LEN) as u64;

/// Where a writer stands, recomputed from its outbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriterPosition {
    pub generation: u32,
    pub epoch: u32,
    /// The seq the next record of this epoch takes.
    pub next_seq: u32,
    /// `t` through `next_seq − 1`.
    pub t: [u8; 128],
    /// The epoch's `u_prev`.
    pub u_prev: [u8; 128],
    pub last_rh: [u8; 128],
    /// The epoch ended in a final checkpoint, and whether that was a seal.
    pub is_final: bool,
    pub final_is_seal: bool,
    pub epoch_bytes: u64,
    pub opened_at_ms: i64,
    /// An entry stands unsealed: no seal follows it (§6.3). Counted from the
    /// first record the position was recomputed from.
    pub unsealed: bool,
}

impl WriterPosition {
    /// `u` for the next epoch's open; defined once this epoch is final.
    pub fn u_after(&self) -> Option<[u8; 128]> {
        self.is_final.then(|| u_next(&self.u_prev, &self.last_rh))
    }
}

/// Whether an entry stands unsealed after a record of `kind`, given whether
/// one did before it.
pub fn stands_unsealed(before: bool, kind: Kind) -> bool {
    match kind {
        Kind::Entry => true,
        Kind::Seal => false,
        Kind::Open | Kind::Mark => before,
    }
}

/// How a run ends (§6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunEnd {
    /// The run did its work, or reached its time budget with the time a seal
    /// takes kept in reserve.
    Finished,
    /// The run was told to stop at once.
    Cancelled,
}

/// The writer rule (§6.3): the kind of a run's closing checkpoint, from
/// whether an entry stands unsealed before it and whether a seal is due by
/// the writer's seal interval.
pub fn closing_kind(unsealed: bool, seal_due: bool, end: RunEnd) -> Kind {
    match end {
        RunEnd::Finished if unsealed || seal_due => Kind::Seal,
        _ => Kind::Mark,
    }
}

/// Whether a seal is due at `now_ms` (§6.3): the device's seal clock, the
/// wall time of its newest seal or its enrolment time while it has none, is
/// more than `interval_ms` old.
pub fn seal_due(
    newest_seal_ms: Option<i64>,
    enrolled_at_ms: i64,
    interval_ms: i64,
    now_ms: i64,
) -> bool {
    now_ms.saturating_sub(newest_seal_ms.unwrap_or(enrolled_at_ms)) > interval_ms
}

/// Checks one run, the records of one epoch from its open to its final
/// checkpoint, against the writer rule (§6.3), given whether an entry stood
/// unsealed when it began and whether a seal was due by the writer's seal
/// interval when it closed; a run is taken to have had the time its first
/// seal takes. Returns whether an entry stands unsealed after it. Judges do
/// not apply this rule; it states what an honest writer writes.
pub fn check_run<B: AsRef<[u8]>>(
    unsealed_before: bool,
    seal_due: bool,
    run: &[B],
    end: RunEnd,
) -> Result<bool, Error> {
    let mut unsealed = unsealed_before;
    let mut first_checkpoint = true;
    let mut closed = false;
    for (i, r) in run.iter().enumerate() {
        let rec = Record::parse(r.as_ref())?;
        let kind = rec.header.kind;
        if closed {
            return Err(Error::Rule("a record after the run's final checkpoint"));
        }
        if (i == 0) != (kind == Kind::Open) {
            return Err(Error::Rule("a run is one epoch from its open"));
        }
        if kind.is_checkpoint() {
            if rec.checkpoint_msg()?.is_final {
                if kind != closing_kind(unsealed, seal_due, end) {
                    return Err(Error::Rule(match (end, unsealed, seal_due) {
                        (RunEnd::Cancelled, _, _) => "a cancelled run closes with a seal",
                        (RunEnd::Finished, true, _) => {
                            "a run closes with a mark while an entry stands unsealed"
                        }
                        (RunEnd::Finished, false, true) => {
                            "a run closes with a mark while a seal is due"
                        }
                        (RunEnd::Finished, false, false) => {
                            "a run closes with a seal while no entry stands unsealed"
                        }
                    }));
                }
                closed = true;
            } else if first_checkpoint && unsealed_before && kind != Kind::Seal {
                return Err(Error::Rule(
                    "a run that begins while an entry stands unsealed opens with a mark",
                ));
            }
            first_checkpoint = false;
        }
        unsealed = stands_unsealed(unsealed, kind);
    }
    if !closed {
        return Err(Error::Rule("a run ends in a final checkpoint"));
    }
    Ok(unsealed)
}

/// One point of the outbox's history: a record's position and `t` through it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryPoint {
    pub pos: Position,
    pub t: [u8; 128],
}

/// Walks the outbox in order and returns the position after its last record
/// and every `(position, t)` it passed. The outbox holds this device's
/// records; it may start at any open.
pub fn recompute(
    outbox: &[Vec<u8>],
    tenant: &TenantId,
    device: &DeviceId,
) -> Result<(Option<WriterPosition>, Vec<HistoryPoint>), Error> {
    let start = outbox
        .iter()
        .position(|r| Header::parse(r).is_ok_and(|h| h.kind == Kind::Open));
    let Some(start) = start else {
        return if outbox.is_empty() {
            Ok((None, Vec::new()))
        } else {
            Err(Error::Rule("outbox does not start at an open"))
        };
    };
    if start != 0 {
        return Err(Error::Rule("outbox does not start at an open"));
    }
    let mut pos: Option<WriterPosition> = None;
    let mut history = Vec::with_capacity(outbox.len());
    for r in outbox {
        let rec = Record::parse(r)?;
        let h = rec.header;
        if h.tenant != *tenant || h.device != *device {
            return Err(Error::Rule("outbox record of another stream"));
        }
        let rec_hash = rh(r)?;
        let next = match (h.kind, pos) {
            (Kind::Open, prev) => {
                let m = rec.open_msg()?;
                if let Some(p) = prev {
                    if p.u_after() != Some(m.u_prev) {
                        return Err(Error::Rule("outbox open does not follow its predecessor"));
                    }
                }
                WriterPosition {
                    generation: h.generation,
                    epoch: h.epoch,
                    next_seq: 1,
                    t: rec_hash,
                    u_prev: m.u_prev,
                    last_rh: rec_hash,
                    is_final: false,
                    final_is_seal: false,
                    epoch_bytes: r.len() as u64,
                    opened_at_ms: m.wall_time_ms,
                    unsealed: prev.is_some_and(|p| p.unsealed),
                }
            }
            (_, Some(p)) => {
                if (h.generation, h.epoch, h.seq) != (p.generation, p.epoch, p.next_seq)
                    || p.is_final
                {
                    return Err(Error::Rule("outbox records are not contiguous"));
                }
                let mut q = p;
                q.next_seq += 1;
                q.t = t_next(&p.t, &rec_hash);
                q.last_rh = rec_hash;
                q.epoch_bytes += r.len() as u64;
                q.unsealed = stands_unsealed(p.unsealed, h.kind);
                if h.kind.is_checkpoint() {
                    let m = rec.checkpoint_msg()?;
                    q.is_final = m.is_final;
                    q.final_is_seal = m.is_final && h.kind == Kind::Seal;
                }
                q
            }
            (_, None) => unreachable!("the outbox starts at an open"),
        };
        history.push(HistoryPoint {
            pos: h.position(),
            t: next.t,
        });
        pos = Some(next);
    }
    Ok((pos, history))
}

/// What the writer does after the vault refused a batch and named its head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The head is a point of our own history: continue after it.
    ResumeAfter(Position),
    /// The vault holds other bytes at our position: stop and alarm.
    Alarm,
}

/// Decides a refusal from the outbox history and the head the vault named,
/// as `(position of its last record, t through it)`.
pub fn on_refusal(history: &[HistoryPoint], stored: Option<HistoryPoint>) -> Refusal {
    match stored {
        None => Refusal::Alarm,
        Some(s) if history.contains(&s) => Refusal::ResumeAfter(s.pos),
        Some(_) => Refusal::Alarm,
    }
}

/// The checkpoint fields the writer's caller supplies.
#[derive(Clone, Copy, Debug)]
pub struct CheckpointInput {
    pub wall_time_ms: i64,
    pub directory: Pin,
    pub source_as_of_ms: i64,
    pub last_import: ImportResult,
}

/// A device's writer for one generation at a time.
pub struct Writer {
    tenant: TenantId,
    device: DeviceId,
    signer: Signer,
    /// The generation `chain` belongs to.
    generation: u32,
    chain: ChainKey,
    ek: Option<EpochKey>,
    pos: Option<WriterPosition>,
}

impl Writer {
    /// A writer at the position its outbox yields. `rk` is the key of the
    /// outbox's generation (of the generation to start in, if it is empty).
    pub fn new(
        tenant: TenantId,
        signer: Signer,
        rk: &ReaderKey,
        outbox: &[Vec<u8>],
    ) -> Result<Self, Error> {
        let device = signer.key_set().device_id();
        let (pos, _) = recompute(outbox, &tenant, &device)?;
        if let Some(p) = pos {
            if p.generation != rk.generation() {
                return Err(Error::Rule("reader key is not of the outbox's generation"));
            }
        }
        let chain = ChainKey::at(rk.writer_key(&device), pos.map_or(0, |p| p.epoch));
        let ek = pos
            .filter(|p| !p.is_final)
            .map(|p| chain.epoch_key(&tenant, &device, p.generation));
        Ok(Writer {
            tenant,
            device,
            signer,
            generation: rk.generation(),
            chain,
            ek,
            pos,
        })
    }

    pub fn device(&self) -> DeviceId {
        self.device
    }

    pub fn position(&self) -> Option<WriterPosition> {
        self.pos
    }

    /// An entry stands unsealed (§6.3).
    pub fn unsealed(&self) -> bool {
        self.pos.is_some_and(|p| p.unsealed)
    }

    /// The kind of the closing checkpoint of a run ending now (§6.3).
    pub fn closing_kind(&self, seal_due: bool, end: RunEnd) -> Kind {
        closing_kind(self.unsealed(), seal_due, end)
    }

    /// An epoch is open and has not ended.
    pub fn in_epoch(&self) -> bool {
        self.pos.is_some_and(|p| !p.is_final)
    }

    /// Whether the open epoch must close before another record of `len`
    /// bytes, at wall time `now_ms`.
    pub fn must_close(&self, len: usize, now_ms: i64) -> bool {
        self.pos.is_some_and(|p| {
            !p.is_final
                && (p.next_seq >= MAX_SEQ
                    || p.epoch_bytes + len as u64 + FINAL_RESERVE > MAX_EPOCH_BYTES
                    || now_ms - p.opened_at_ms >= MAX_EPOCH_MS)
        })
    }

    /// After a crash: the final mark that ends a dangling epoch, if one is open.
    pub fn recover(&mut self, input: CheckpointInput) -> Result<Option<Vec<u8>>, Error> {
        if !self.in_epoch() {
            return Ok(None);
        }
        self.checkpoint(Kind::Mark, true, input).map(Some)
    }

    /// Opens the next epoch in the current generation (or the device's first).
    pub fn open(
        &mut self,
        wall_time_ms: i64,
        software: &str,
        directory: Pin,
    ) -> Result<Vec<u8>, Error> {
        let mut chain = self.chain.clone();
        let (epoch, u_prev) = match self.pos {
            None => (0, genesis(&self.tenant, &self.device)),
            Some(p) => {
                let u = p
                    .u_after()
                    .ok_or(Error::Rule("the open epoch has not ended"))?;
                chain.advance();
                (p.epoch + 1, u)
            }
        };
        debug_assert_eq!(chain.epoch(), epoch);
        self.write_open(
            chain,
            self.generation,
            u_prev,
            wall_time_ms,
            software,
            directory,
        )
    }

    /// Opens epoch 0 of a newer generation. The current epoch must have
    /// ended in a final seal.
    pub fn open_generation(
        &mut self,
        rk: &ReaderKey,
        wall_time_ms: i64,
        software: &str,
        directory: Pin,
    ) -> Result<Vec<u8>, Error> {
        let p = self
            .pos
            .ok_or(Error::Rule("a device's first open uses open()"))?;
        if !p.final_is_seal {
            return Err(Error::Rule(
                "close the old generation with a final seal first",
            ));
        }
        if rk.generation() <= p.generation {
            return Err(Error::Rule("generations only grow"));
        }
        let u_prev = p.u_after().expect("final");
        self.write_open(
            ChainKey::start(rk.writer_key(&self.device)),
            rk.generation(),
            u_prev,
            wall_time_ms,
            software,
            directory,
        )
    }

    /// Builds the open of `chain`'s epoch, and only once that succeeded moves the
    /// writer to it, so a refused open leaves the writer where it was.
    fn write_open(
        &mut self,
        chain: ChainKey,
        generation: u32,
        u_prev: [u8; 128],
        wall_time_ms: i64,
        software: &str,
        directory: Pin,
    ) -> Result<Vec<u8>, Error> {
        let epoch = chain.epoch();
        let msg = proto::Open {
            wall_time_ms,
            software: software.to_string(),
            directory: Some(directory.to_proto()),
            u_prev: u_prev.to_vec().into(),
        }
        .encode_to_vec();
        let header = self.header(Kind::Open, generation, epoch, 0);
        let rec = build_clear(&header, &msg, &self.signer, false)?;
        let r = rh(&rec)?;
        let unsealed = self.unsealed();
        self.ek = Some(chain.epoch_key(&self.tenant, &self.device, generation));
        self.chain = chain;
        self.generation = generation;
        self.pos = Some(WriterPosition {
            generation,
            epoch,
            next_seq: 1,
            t: r,
            u_prev,
            last_rh: r,
            is_final: false,
            final_is_seal: false,
            epoch_bytes: rec.len() as u64,
            opened_at_ms: wall_time_ms,
            unsealed,
        });
        Ok(rec)
    }

    /// Seals an encoded `Entry` at the next position.
    pub fn append(&mut self, entry: &[u8], now_ms: i64) -> Result<Vec<u8>, Error> {
        let p = self.open_position()?;
        let len = crate::pad::padded_len(4 + entry.len() as u64) as usize + ENTRY_OVERHEAD;
        if self.must_close(len, now_ms) {
            return Err(Error::Rule(
                "epoch limit reached: write the final checkpoint",
            ));
        }
        let ek = self.ek.as_ref().expect("an open epoch has its key");
        let rec = seal_entry(ek, p.next_seq, entry)?;
        self.advance(&rec, Kind::Entry, false)?;
        Ok(rec)
    }

    /// Writes a mark or seal at the next position.
    pub fn checkpoint(
        &mut self,
        kind: Kind,
        is_final: bool,
        input: CheckpointInput,
    ) -> Result<Vec<u8>, Error> {
        if !kind.is_checkpoint() {
            return Err(Error::Rule("not a checkpoint kind"));
        }
        let p = self.open_position()?;
        if !is_final && self.must_close(FINAL_RESERVE as usize, input.wall_time_ms) {
            return Err(Error::Rule(
                "epoch limit reached: write the final checkpoint",
            ));
        }
        let msg = proto::Checkpoint {
            wall_time_ms: input.wall_time_ms,
            directory: Some(input.directory.to_proto()),
            t_prev: p.t.to_vec().into(),
            u_prev: p.u_prev.to_vec().into(),
            r#final: is_final,
            source_as_of_ms: input.source_as_of_ms,
            last_import: input.last_import as i32,
        }
        .encode_to_vec();
        let header = self.header(kind, p.generation, p.epoch, p.next_seq);
        let rec = build_clear(&header, &msg, &self.signer, false)?;
        self.advance(&rec, kind, is_final)?;
        if is_final {
            self.ek = None;
        }
        Ok(rec)
    }

    fn open_position(&self) -> Result<WriterPosition, Error> {
        self.pos
            .filter(|p| !p.is_final)
            .ok_or(Error::Rule("no open epoch"))
    }

    fn header(&self, kind: Kind, generation: u32, epoch: u32, seq: u32) -> Header {
        Header {
            kind,
            tenant: self.tenant,
            device: self.device,
            generation,
            epoch,
            seq,
            salt: [0; 32],
        }
    }

    fn advance(&mut self, rec: &[u8], kind: Kind, is_final: bool) -> Result<(), Error> {
        let p = self.pos.as_mut().expect("open epoch");
        let r = rh(rec)?;
        p.t = t_next(&p.t, &r);
        p.last_rh = r;
        p.next_seq += 1;
        p.epoch_bytes += rec.len() as u64;
        p.is_final = is_final;
        p.final_is_seal = is_final && kind == Kind::Seal;
        p.unsealed = stands_unsealed(p.unsealed, kind);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ArchiveKey;
    use crate::stream::{Head, Rules, SignatureCheck, Stored, apply_batch};

    const T0: i64 = 1_766_000_000_000;

    fn pin() -> Pin {
        Pin {
            version: 1,
            body_hash: [1; 128],
        }
    }

    fn input(wall: i64) -> CheckpointInput {
        CheckpointInput {
            wall_time_ms: wall,
            directory: pin(),
            source_as_of_ms: 0,
            last_import: ImportResult::None,
        }
    }

    struct Setup {
        tenant: TenantId,
        signer: Signer,
        rk: ReaderKey,
    }

    fn setup() -> Setup {
        let root = ArchiveKey::from_bytes([7; 64]);
        Setup {
            tenant: [9; 16],
            signer: Signer::from_seeds(&[5; 32], &[[6; 24]; 3], &[[7; 24]; 3]),
            rk: root.reader_key(1).unwrap(),
        }
    }

    fn verify(s: &Setup, batches: &[&[Vec<u8>]]) -> Result<Head, Error> {
        let keys = s.signer.key_set();
        let rules = Rules {
            tenant: s.tenant,
            device: keys.device_id(),
            keys,
            signatures: SignatureCheck::Ed25519Only,
            generation_listed: &|g| g == 1,
            pin_known: &|p| *p == pin(),
            redacted: &|_, _| false,
            revoked: None,
        };
        let mut head: Option<Head> = None;
        for b in batches {
            let batch: Vec<Stored> = b.iter().map(|r| Stored::Record(r)).collect();
            head = Some(apply_batch(head.as_ref(), &batch, &rules)?.head);
        }
        head.ok_or(Error::Rule("no batch"))
    }

    #[test]
    fn writer_output_passes_the_stream_rules_and_recomputes() {
        let s = setup();
        let mut w = Writer::new(s.tenant, s.signer.clone(), &s.rk, &[]).unwrap();
        let mut outbox = vec![w.open(T0, "test", pin()).unwrap()];
        outbox.push(w.append(b"one", T0 + 1).unwrap());
        outbox.push(w.checkpoint(Kind::Mark, false, input(T0 + 2)).unwrap());
        // A crash here: a new writer from the outbox continues at the same place.
        let mut w2 = Writer::new(s.tenant, s.signer.clone(), &s.rk, &outbox).unwrap();
        assert_eq!(w2.position(), w.position());
        outbox.push(w2.append(b"two", T0 + 3).unwrap());
        // Another crash: recovery ends the dangling epoch with a final mark.
        let mut w3 = Writer::new(s.tenant, s.signer.clone(), &s.rk, &outbox).unwrap();
        outbox.push(w3.recover(input(T0 + 4)).unwrap().unwrap());
        assert!(w3.recover(input(T0 + 5)).unwrap().is_none());
        outbox.push(w3.open(T0 + 6, "test", pin()).unwrap());
        outbox.push(w3.checkpoint(Kind::Mark, true, input(T0 + 7)).unwrap());
        let head = verify(&s, &[&outbox[0..3], &outbox[3..5], &outbox[5..7]]).unwrap();
        let (pos, history) =
            recompute(&outbox, &s.tenant, &s.signer.key_set().device_id()).unwrap();
        let pos = pos.unwrap();
        assert_eq!((pos.epoch, pos.next_seq, pos.t), (1, 2, head.t));
        assert_eq!(history.len(), outbox.len());

        // Entries of the recomputed writer open with the epoch key a reader derives.
        let ek = crate::chain::ChainKey::start(s.rk.writer_key(&w.device())).epoch_key(
            &s.tenant,
            &w.device(),
            1,
        );
        assert_eq!(crate::entry::open_entry(&ek, &outbox[3]).unwrap(), b"two");
    }

    #[test]
    fn a_refused_open_leaves_the_writer_where_it_was() {
        let s = setup();
        let mut w = Writer::new(s.tenant, s.signer.clone(), &s.rk, &[]).unwrap();
        let mut outbox = vec![w.open(T0, "test", pin()).unwrap()];
        outbox.push(w.checkpoint(Kind::Mark, true, input(T0 + 1)).unwrap());
        let too_long = "x".repeat(MAX_MSG + 1);
        assert!(w.open(T0 + 2, &too_long, pin()).is_err());
        outbox.push(w.open(T0 + 3, "test", pin()).unwrap());
        outbox.push(w.append(b"after a refused open", T0 + 4).unwrap());
        outbox.push(w.checkpoint(Kind::Mark, true, input(T0 + 5)).unwrap());
        verify(&s, &[&outbox[0..2], &outbox[2..5]]).unwrap();
        // The entry opens with the reader's key of the epoch its header names.
        let ek = crate::chain::ChainKey::at(s.rk.writer_key(&w.device()), 1).epoch_key(
            &s.tenant,
            &w.device(),
            1,
        );
        assert_eq!(
            crate::entry::open_entry(&ek, &outbox[3]).unwrap(),
            b"after a refused open"
        );
    }

    #[test]
    fn a_seal_counts_as_full_only_under_the_full_check() {
        let s = setup();
        let mut w = Writer::new(s.tenant, s.signer.clone(), &s.rk, &[]).unwrap();
        let batch = [
            w.open(T0, "test", pin()).unwrap(),
            w.checkpoint(Kind::Seal, true, input(T0 + 1)).unwrap(),
        ];
        let stored: Vec<Stored> = batch.iter().map(|r| Stored::Record(r)).collect();
        let keys = s.signer.key_set();
        for (check, sealed) in [
            (SignatureCheck::Ed25519Only, false),
            (SignatureCheck::Full, true),
        ] {
            let rules = Rules {
                tenant: s.tenant,
                device: keys.device_id(),
                keys,
                signatures: check,
                generation_listed: &|g| g == 1,
                pin_known: &|p| *p == pin(),
                redacted: &|_, _| false,
                revoked: None,
            };
            let head = apply_batch(None, &stored, &rules).unwrap().head;
            assert_eq!((head.sealed, head.signatures), (sealed, check));
            assert_eq!(head.newest_seal_wall_ms.is_some(), sealed);
        }
    }

    #[test]
    fn refusals_resume_only_on_own_history() {
        let s = setup();
        let mut w = Writer::new(s.tenant, s.signer.clone(), &s.rk, &[]).unwrap();
        let mut outbox = vec![w.open(T0, "test", pin()).unwrap()];
        outbox.push(w.append(b"one", T0 + 1).unwrap());
        outbox.push(w.checkpoint(Kind::Mark, false, input(T0 + 2)).unwrap());
        let (_, history) = recompute(&outbox, &s.tenant, &w.device()).unwrap();
        let own = history[2];
        assert_eq!(
            on_refusal(&history, Some(own)),
            Refusal::ResumeAfter(own.pos)
        );
        let mut foreign = own;
        foreign.t[0] ^= 1;
        assert_eq!(on_refusal(&history, Some(foreign)), Refusal::Alarm);
        assert_eq!(on_refusal(&history, None), Refusal::Alarm);
    }

    #[test]
    fn a_cloned_writer_reuses_no_entry_key() {
        // Two copies of one writer state (a VM clone) write different entries
        // at the same position: their salts, and so their keys, differ.
        let s = setup();
        let mut w = Writer::new(s.tenant, s.signer.clone(), &s.rk, &[]).unwrap();
        let outbox = vec![w.open(T0, "test", pin()).unwrap()];
        let mut a = Writer::new(s.tenant, s.signer.clone(), &s.rk, &outbox).unwrap();
        let mut b = Writer::new(s.tenant, s.signer.clone(), &s.rk, &outbox).unwrap();
        let ra = a.append(b"from the original", T0 + 1).unwrap();
        let rb = b.append(b"from the clone", T0 + 1).unwrap();
        let same = b.append(b"from the original", T0 + 1).unwrap();
        let salt = |r: &[u8]| Header::parse(r).unwrap().salt;
        assert_eq!(
            Header::parse(&ra).unwrap().seq,
            Header::parse(&rb).unwrap().seq
        );
        assert_ne!(salt(&ra), salt(&rb));
        // Even an equal plaintext gets a fresh salt from fresh OS randomness.
        assert_ne!(salt(&ra), salt(&same));
    }

    #[test]
    fn epoch_and_generation_rules() {
        let s = setup();
        let mut w = Writer::new(s.tenant, s.signer.clone(), &s.rk, &[]).unwrap();
        assert!(w.append(b"x", T0).is_err(), "no open epoch");
        let open = w.open(T0, "test", pin()).unwrap();
        assert!(w.open(T0, "test", pin()).is_err(), "epoch still open");
        assert!(w.must_close(10, T0 + MAX_EPOCH_MS));
        assert!(w.append(b"late", T0 + MAX_EPOCH_MS).is_err());
        let rk2 = ArchiveKey::from_bytes([7; 64]).reader_key(2).unwrap();
        let mark = w.checkpoint(Kind::Mark, true, input(T0 + 1)).unwrap();
        assert!(
            w.open_generation(&rk2, T0 + 2, "test", pin()).is_err(),
            "a generation closes with a final seal"
        );
        assert!(Writer::new(s.tenant, s.signer.clone(), &rk2, &[open, mark]).is_err());
    }

    #[test]
    fn the_writer_rule_follows_what_stands_unsealed() {
        let s = setup();
        let mut w = Writer::new(s.tenant, s.signer.clone(), &s.rk, &[]).unwrap();
        // A cancelled run: an entry, then the closing mark.
        let mut outbox = vec![w.open(T0, "test", pin()).unwrap()];
        outbox.push(w.append(b"one", T0 + 1).unwrap());
        assert!(w.unsealed());
        let end = w.closing_kind(false, RunEnd::Cancelled);
        assert_eq!(end, Kind::Mark);
        outbox.push(w.checkpoint(end, true, input(T0 + 2)).unwrap());
        let run1 = outbox.len();
        // The next run opens with a seal over it, writes, and closes with a seal.
        let mut w = Writer::new(s.tenant, s.signer.clone(), &s.rk, &outbox).unwrap();
        assert!(w.unsealed(), "recomputed from the outbox");
        outbox.push(w.open(T0 + 3, "test", pin()).unwrap());
        assert!(w.unsealed(), "an open seals nothing");
        outbox.push(w.checkpoint(Kind::Seal, false, input(T0 + 4)).unwrap());
        assert!(!w.unsealed());
        outbox.push(w.append(b"two", T0 + 5).unwrap());
        let end = w.closing_kind(false, RunEnd::Finished);
        assert_eq!(end, Kind::Seal);
        outbox.push(w.checkpoint(end, true, input(T0 + 6)).unwrap());
        let run2 = outbox.len();
        // A run that writes nothing closes with a mark.
        assert_eq!(w.closing_kind(false, RunEnd::Finished), Kind::Mark);
        outbox.push(w.open(T0 + 7, "test", pin()).unwrap());
        outbox.push(w.checkpoint(Kind::Mark, true, input(T0 + 8)).unwrap());

        assert_eq!(
            check_run(false, false, &outbox[..run1], RunEnd::Cancelled),
            Ok(true)
        );
        assert_eq!(
            check_run(true, false, &outbox[run1..run2], RunEnd::Finished),
            Ok(false)
        );
        assert_eq!(
            check_run(false, false, &outbox[run2..], RunEnd::Finished),
            Ok(false)
        );
        assert!(check_run(false, false, &outbox[..run1], RunEnd::Finished).is_err());
        assert!(check_run(false, false, &outbox[run2..], RunEnd::Cancelled).is_ok());
        assert!(check_run(true, false, &outbox[run2..], RunEnd::Finished).is_err());
        assert!(check_run(false, false, &outbox[..run1 - 1], RunEnd::Cancelled).is_err());
        // With a seal due, a run that writes nothing closes with a seal, and
        // a cancelled one still with a mark.
        assert_eq!(w.closing_kind(true, RunEnd::Finished), Kind::Seal);
        assert_eq!(w.closing_kind(true, RunEnd::Cancelled), Kind::Mark);
        assert!(check_run(false, true, &outbox[run2..], RunEnd::Finished).is_err());
        assert!(check_run(false, true, &outbox[run2..], RunEnd::Cancelled).is_ok());
        assert!(seal_due(Some(T0), 0, 10, T0 + 11) && !seal_due(Some(T0), 0, 10, T0 + 10));
        assert!(seal_due(None, T0, 10, T0 + 11));
        let (pos, _) = recompute(&outbox, &s.tenant, &w.device()).unwrap();
        assert_eq!(pos, w.position());
    }
}
