//! A device's writer (spec/format.md §6.3, §7.3, §10.1): outbox on disk,
//! batches to a store, resume after a refusal, blobs before the entries
//! that name them and resumed across process deaths, generation changes, and
//! runs closed by the writer rule.
//!
//! The device's signing keys come from the caller. State directory (mode
//! 0700):
//! - `outbox.seg`: every finished record, in the segment frame format,
//!   synced before it is uploaded;
//! - `writer.json`: how many outbox records the store holds and, for a
//!   caller that keeps them until its index learned them, how many of those
//!   it learned; the source clock, the newest seal time, a generation the writer waits for, and the
//!   progress of an unfinished blob (its id, `BS` under a local seal, `h`, the
//!   caller's own hash of the file, the next chunk and the hashes of the
//!   sealed chunks around it);
//! - `directory.stmt`: the highest directory version seen.
//!
//! The position, and whether an entry stands unsealed, are always
//! recomputed from the outbox.
//!
//! A run is [`DeviceWriter::start`], appends and [`DeviceWriter::flush`]es,
//! and [`DeviceWriter::finish`]: its first checkpoint is a seal when it began
//! with an entry unsealed, and its closing checkpoint follows
//! [`inkluse_core::writer::closing_kind`]: a seal when an entry stands
//! unsealed, or when the newest seal is older than
//! [`WriterConfig::seal_every_ms`].

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use inkluse_core::blob::{BlobRef, CHUNK, chunk_count, chunk_len, seal_chunk};
use inkluse_core::directory::VerifiedDirectory;
use inkluse_core::keys::{DeviceId, OwnerAnchor, ReaderKey, TenantId, tenant_id};
use inkluse_core::local::{BLOB_SECRET, open_local, seal_local};
use inkluse_core::primitives::{Key, os_random};
use inkluse_core::proto::{self, ImportResult};
use inkluse_core::record::{Header, Kind, Pin};
use inkluse_core::sig::Signer;
use inkluse_core::text::{b64url_decode, b64url_encode, hex_decode, hex_encode};
use inkluse_core::writer::{
    CheckpointInput, Refusal, RunEnd, Writer, on_refusal, recompute, seal_due, stands_unsealed,
};
use inkluse_core::{Error as FormatError, h2};
use prost::Message;
use serde::{Deserialize, Serialize};

use crate::cancel::Cancel;
use crate::directory::{current_version, fetch_versions};
use crate::error::{Error, Result};
use crate::rules::h2_stream;
use crate::store::folder::decode_statement;
use crate::store::{BatchAnswer, BlobId, ChunkAnswer, Served, Store, StoredHead, segment};

/// Attempts at one blob under fresh ids before giving up.
const BLOB_ATTEMPTS: usize = 3;

const OUTBOX: &str = "outbox.seg";
const STATE: &str = "writer.json";
const DIRECTORY_FILE: &str = "directory.stmt";

/// What a writer is configured with besides its state directory.
#[derive(Clone, Debug)]
pub struct WriterConfig {
    /// Written into every open, e.g. "inkluse-import 0.1.0".
    pub software: String,
    /// A non-final mark is written and the batch uploaded once this many
    /// record bytes wait; the vault's batch limit must be above it.
    pub batch_bytes: usize,
    /// A run closes with a seal, even with nothing unsealed, once the newest
    /// seal is older than this (§6.3); below the judges' seal warning.
    pub seal_every_ms: i64,
}

#[derive(Serialize, Deserialize, Default)]
struct Persisted {
    /// Outbox records the store is known to hold, from the start of the file.
    acked: usize,
    source_as_of_ms: i64,
    last_import: i32,
    newest_seal_wall_ms: Option<i64>,
    /// The active generation the writer has no key for; it wrote its one
    /// FAILED seal and writes nothing more until it has the key.
    waiting_for_generation: Option<u32>,
    /// The blob being uploaded, until it is complete.
    #[serde(default)]
    blob: Option<BlobProgress>,
    /// Outbox records, from the start of the file, the caller's index
    /// learned; set once [`DeviceWriter::keep_until_learned`] was called.
    #[serde(default)]
    learned: Option<usize>,
}

/// An unfinished upload as `writer.json` keeps it.
#[derive(Clone, Serialize, Deserialize)]
struct BlobProgress {
    /// Hex.
    id: String,
    /// The generation whose read key seals the secret.
    generation: u32,
    /// base64url of `BS` under a local seal of that generation's read key
    /// (§10.5), with the blob id as its context.
    sealed_secret: String,
    /// base64url of `h`.
    plaintext_hash: String,
    /// Hex of the caller's own hash of the file.
    source_hash: String,
    size: u64,
    chunk_count: u32,
    /// Chunks `0 .. next_chunk` are stored.
    next_chunk: u32,
    /// base64url of `H2` of the sealed chunks `next_chunk − 1` (when there
    /// is one) and `next_chunk`, kept before `next_chunk` is sent: a resumed
    /// upload sends neither again unless it seals them to the same bytes, so
    /// no key and nonce ever meet two plaintexts.
    #[serde(default)]
    sent: Vec<String>,
    /// base64url of `HC` once the vault completed the blob: kept until the
    /// entry naming the blob is in the outbox, so that a process ended
    /// before it does not upload the file again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    completed: Option<String>,
}

/// An unfinished upload, or a completed one whose entry is not written yet,
/// as the caller sees it: which file to offer [`DeviceWriter::put_blob`]
/// first, to continue it or to have its reference again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingBlob {
    pub id: BlobId,
    pub plaintext_hash: [u8; 128],
    /// The hash the caller passed for the file.
    pub source_hash: Vec<u8>,
    pub size: u64,
    pub chunk_count: u32,
    pub next_chunk: u32,
}

/// How an upload attempt ended.
enum Upload {
    Done([u8; 128]),
    /// The vault no longer holds the unfinished upload, or the file seals
    /// to other chunks than the ones sent before: it starts over.
    Dropped,
}

/// Where a persisted upload resumes: its id and `BS`, the next chunk, and
/// the hashes of the sealed chunks that may be at the vault already.
struct Resume {
    id: BlobId,
    bs: Key,
    start: u32,
    sent: Vec<[u8; 128]>,
}

/// Where a writer stands, for status output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriterStatus {
    pub device: DeviceId,
    pub generation: Option<u32>,
    pub epoch: Option<u32>,
    pub next_seq: Option<u32>,
    pub in_epoch: bool,
    /// Outbox records not yet known to be stored.
    pub unacked: usize,
    pub newest_seal_wall_ms: Option<i64>,
    pub waiting_for_generation: Option<u32>,
    /// An entry of the stream stands unsealed (§6.3).
    pub unsealed: bool,
}

pub struct DeviceWriter<'a> {
    dir: PathBuf,
    store: &'a dyn Store,
    config: WriterConfig,
    oa: OwnerAnchor,
    tenant: TenantId,
    signer: Signer,
    device: DeviceId,
    keys: Vec<ReaderKey>,
    outbox: Vec<Vec<u8>>,
    outbox_file: File,
    state: Persisted,
    directory: Option<VerifiedDirectory>,
    writer: Option<Writer>,
    /// The open epoch was opened by this process (a dangling one is not).
    opened_here: bool,
    /// This run began with an entry unsealed: its first checkpoint is a seal.
    seal_first: bool,
    cancel: Option<Cancel>,
}

impl<'a> DeviceWriter<'a> {
    /// Creates an empty state directory; an existing one is refused.
    pub fn init(dir: &Path) -> Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| Error::io(dir, e))?;
        if dir.join(STATE).exists() {
            return Err(Error::io(
                dir.join(STATE),
                std::io::Error::from(std::io::ErrorKind::AlreadyExists),
            ));
        }
        let state = serde_json::to_vec(&Persisted::default()).expect("serializable");
        write_atomic_here(dir, &dir.join(STATE), &state)
    }

    /// Opens a state directory for the device with `signer`'s keys. `keys`
    /// are the read key's generation keys. Nothing is uploaded until the
    /// first call that writes or [`DeviceWriter::upload`].
    pub fn open(
        dir: &Path,
        store: &'a dyn Store,
        signer: &Signer,
        keys: Vec<ReaderKey>,
        config: WriterConfig,
    ) -> Result<Self> {
        let signer = signer.clone();
        let device = signer.key_set().device_id();
        let oa = *store.owner_anchor();
        let tenant = tenant_id(&oa);

        let state_path = dir.join(STATE);
        let state: Persisted =
            serde_json::from_slice(&fs::read(&state_path).map_err(|e| Error::io(&state_path, e))?)
                .map_err(|e| Error::Protocol(format!("{}: {e}", state_path.display())))?;

        let outbox_path = dir.join(OUTBOX);
        let bytes = match fs::read(&outbox_path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(Error::io(&outbox_path, e)),
        };
        let (frames, len) = segment::decode(&bytes, OUTBOX)?;
        let outbox = frames
            .into_iter()
            .map(|f| match f {
                Served::Record(r) => Ok(r),
                Served::Tombstone(_) => Err(Error::Protocol("a tombstone in the outbox".into())),
            })
            .collect::<Result<Vec<_>>>()?;
        let mut outbox_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&outbox_path)
            .map_err(|e| Error::io(&outbox_path, e))?;
        // A frame cut short by a crash never counted: drop it.
        outbox_file
            .set_len(len as u64)
            .and_then(|_| outbox_file.seek(SeekFrom::End(0)).map(|_| ()))
            .map_err(|e| Error::io(&outbox_path, e))?;
        if state.acked > outbox.len() || state.learned.is_some_and(|l| l > state.acked) {
            return Err(Error::Protocol(
                "writer state counts more stored records than the outbox holds".into(),
            ));
        }

        let directory = match fs::read(dir.join(DIRECTORY_FILE)) {
            Ok(b) => Some(VerifiedDirectory::verify(&decode_statement(&b)?, &oa)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(Error::io(dir.join(DIRECTORY_FILE), e)),
        };

        let mut w = DeviceWriter {
            dir: dir.to_path_buf(),
            store,
            config,
            oa,
            tenant,
            signer,
            device,
            keys,
            outbox,
            outbox_file,
            state,
            directory,
            writer: None,
            opened_here: false,
            seal_first: false,
            cancel: None,
        };
        if !w.outbox.is_empty() {
            w.rebuild_writer()?;
        }
        Ok(w)
    }

    pub fn device(&self) -> DeviceId {
        self.device
    }

    /// Makes [`Error::Cancelled`] end uploads once `cancel` fires: between
    /// batches and between chunks, and by closing the connection of a store
    /// registered with the same handle.
    pub fn set_cancel(&mut self, cancel: &Cancel) {
        self.cancel = Some(cancel.clone());
    }

    fn cancelled(&self) -> bool {
        self.cancel.as_ref().is_some_and(Cancel::is_cancelled)
    }

    fn check_cancel(&self) -> Result<()> {
        self.cancel.as_ref().map_or(Ok(()), Cancel::check)
    }

    /// A store error, or [`Error::Cancelled`] if the run was cancelled.
    fn after_cancel(&self, e: Error) -> Error {
        if self.cancelled() {
            Error::Cancelled
        } else {
            e
        }
    }

    pub fn status(&self) -> WriterStatus {
        let pos = self.writer.as_ref().and_then(Writer::position);
        WriterStatus {
            device: self.device,
            generation: pos.map(|p| p.generation),
            epoch: pos.map(|p| p.epoch),
            next_seq: pos.map(|p| p.next_seq),
            in_epoch: self.in_epoch(),
            unacked: self.outbox.len() - self.state.acked,
            newest_seal_wall_ms: self.state.newest_seal_wall_ms,
            waiting_for_generation: self.state.waiting_for_generation,
            unsealed: self.writer.as_ref().is_some_and(Writer::unsealed),
        }
    }

    /// Keeps every record the store acknowledged in the outbox until
    /// [`DeviceWriter::learned`] says the caller's index holds it, so an index
    /// that learns from [`DeviceWriter::unlearned`] loses nothing to a process
    /// ended between the store's answer and its own write. Records stored
    /// before the first call count as learned. Persisted: once kept, always.
    pub fn keep_until_learned(&mut self) -> Result<()> {
        if self.state.learned.is_none() {
            self.state.learned = Some(self.state.acked);
            self.save_state()?;
        }
        Ok(())
    }

    /// The records the store acknowledged that the caller's index has not
    /// learned yet, in stream order: whole batches, each ending in its
    /// checkpoint. Empty unless [`DeviceWriter::keep_until_learned`] was
    /// called.
    pub fn unlearned(&self) -> &[Vec<u8>] {
        let to = self.state.acked;
        let from = self.state.learned.unwrap_or(to).min(to);
        &self.outbox[from..to]
    }

    /// The caller's index holds the first `n` records of
    /// [`DeviceWriter::unlearned`]; the outbox may drop them.
    pub fn learned(&mut self, n: usize) -> Result<()> {
        let Some(l) = self.state.learned else {
            return Ok(());
        };
        let from = l.min(self.state.acked);
        if n > self.state.acked - from {
            return Err(Error::Protocol(
                "learned more records than the store acknowledged".into(),
            ));
        }
        self.state.learned = Some(from + n);
        self.save_state()?;
        self.trim()
    }

    /// Whether the store's head of this device's stream is the newest record
    /// it acknowledged to this writer, position and chain value: what a
    /// caller that learns from acknowledgements checks before it trusts
    /// them. Meant after [`DeviceWriter::upload`]: with nothing acknowledged
    /// in the outbox to compare with, the answer is `false`.
    pub fn store_holds_what_it_acknowledged(&self) -> Result<bool> {
        let theirs = self
            .store
            .stream_head(&self.device)?
            .and_then(|h| h.point());
        let (_, history) = recompute(&self.outbox, &self.tenant, &self.device)?;
        let ours = match self.state.acked {
            0 => None,
            n => history.get(n - 1).copied(),
        };
        Ok(match (theirs, ours) {
            (Some(t), Some(o)) => t == o,
            (None, None) => true,
            // A stream this writer has not uploaded to, or one it holds
            // nothing acknowledged of to compare with.
            (Some(_), None) | (None, Some(_)) => false,
        })
    }

    /// The source clock the next checkpoints carry (§6.2).
    pub fn set_source(&mut self, source_as_of_ms: i64, last_import: ImportResult) -> Result<()> {
        self.state.source_as_of_ms = source_as_of_ms;
        self.state.last_import = last_import as i32;
        self.save_state()
    }

    /// Begins a run, making sure an epoch is open, following §10.1: verify
    /// the directory (or continue under the highest seen), stop when
    /// revoked, end a dangling epoch, change generation, and with no key for
    /// the active generation write one FAILED seal and then nothing
    /// ([`Error::NoKeyForGeneration`]).
    pub fn start(&mut self, now_ms: i64) -> Result<()> {
        self.upload()?;
        self.refresh_directory()?;
        let dir = self.directory.clone().ok_or_else(|| {
            Error::WriterStopped("no directory seen yet: a writer never writes without one".into())
        })?;
        let entry = dir
            .device(&self.device)
            .ok_or_else(|| Error::WriterStopped("this device is not in the directory".into()))?;
        if entry.revoked.is_some() {
            return Err(Error::WriterStopped("this device is revoked".into()));
        }
        let active = dir.active_generation();
        if let Some(g) = self.state.waiting_for_generation {
            if self.key(active).is_none() {
                return Err(Error::NoKeyForGeneration {
                    generation: g.max(active),
                });
            }
            self.state.waiting_for_generation = None;
            self.save_state()?;
        }

        if self.in_epoch() && !self.opened_here {
            let input = self.input(now_ms);
            let rec = self.writer_mut()?.recover(input)?;
            if let Some(rec) = rec {
                self.push(rec)?;
            }
            self.upload()?;
        }

        let current = self
            .writer
            .as_ref()
            .and_then(Writer::position)
            .map(|p| p.generation);
        match current {
            None => {
                let Some(rk) = self.key(active).cloned() else {
                    let older = dir
                        .generations
                        .iter()
                        .map(|(g, _)| *g)
                        .filter(|g| self.key(*g).is_some())
                        .max();
                    let Some(g) = older else {
                        return Err(Error::NoKeyForGeneration { generation: active });
                    };
                    let rk = self.key(g).cloned().expect("filtered");
                    self.writer = Some(Writer::new(self.tenant, self.signer.clone(), &rk, &[])?);
                    return self.fail_for_generation(active, now_ms);
                };
                self.writer = Some(Writer::new(self.tenant, self.signer.clone(), &rk, &[])?);
            }
            Some(g) if g == active => {}
            Some(g) if g < active => {
                let Some(rk) = self.key(active).cloned() else {
                    return self.fail_for_generation(active, now_ms);
                };
                self.close_with_seal(now_ms)?;
                let pin = dir.pin;
                let software = self.config.software.clone();
                let rec = self
                    .writer_mut()?
                    .open_generation(&rk, now_ms, &software, pin)?;
                self.push(rec)?;
                self.opened_here = true;
                self.seal_first = false;
                return Ok(());
            }
            Some(g) => {
                return Err(Error::WriterStopped(format!(
                    "the stream is in generation {g}, above the directory's active {active}"
                )));
            }
        }
        if !self.in_epoch() {
            self.open_epoch(now_ms)?;
        }
        Ok(())
    }

    /// Seals an encoded `Entry` into the open epoch (opening one with
    /// [`DeviceWriter::start`] first if needed). An epoch at its limits is
    /// closed by the writer rule and a new one opened; a full batch is
    /// flushed.
    pub fn append(&mut self, entry: &[u8], now_ms: i64) -> Result<()> {
        if !self.in_epoch() {
            self.start(now_ms)?;
        }
        let len = inkluse_core::pad::padded_len(4 + entry.len() as u64) as usize
            + inkluse_core::record::ENTRY_OVERHEAD;
        if self.writer_mut()?.must_close(len, now_ms) {
            let due = self.seal_due(now_ms);
            let kind = self.writer_mut()?.closing_kind(due, RunEnd::Finished);
            self.checkpoint(kind, true, now_ms)?;
            self.upload()?;
            self.start(now_ms)?;
        }
        let rec = self.writer_mut()?.append(entry, now_ms)?;
        self.push(rec)?;
        if self.completed_blob_named_by(entry) {
            self.state.blob = None;
            self.save_state()?;
        }
        if self.pending_bytes() >= self.config.batch_bytes {
            self.flush(now_ms)?;
        }
        Ok(())
    }

    /// Whether `entry` names the completed blob the state keeps.
    fn completed_blob_named_by(&self, entry: &[u8]) -> bool {
        let Some(p) = self.state.blob.as_ref().filter(|p| p.completed.is_some()) else {
            return false;
        };
        let Ok(id) = hex_decode(&p.id) else {
            return false;
        };
        matches!(
            proto::Entry::decode(entry).map(|e| e.kind),
            Ok(Some(proto::entry::Kind::Media(proto::Media { blob: Some(b), .. }))) if b.id[..] == id[..]
        )
    }

    /// Ends the waiting records with a checkpoint and uploads them: a seal
    /// if it is the first of a run that began with an entry unsealed, a mark
    /// otherwise. With nothing written since the last checkpoint, it only
    /// uploads.
    pub fn flush(&mut self, now_ms: i64) -> Result<()> {
        if !self.in_epoch() || self.since_checkpoint() == 0 {
            return self.upload();
        }
        if self.writer_mut()?.must_close(0, now_ms) {
            let due = self.seal_due(now_ms);
            let kind = self.writer_mut()?.closing_kind(due, RunEnd::Finished);
            self.checkpoint(kind, true, now_ms)?;
        } else {
            let kind = if self.seal_first {
                Kind::Seal
            } else {
                Kind::Mark
            };
            self.checkpoint(kind, false, now_ms)?;
        }
        self.upload()
    }

    /// Ends the run: the closing checkpoint is a seal when the run finished
    /// and an entry stands unsealed or a seal is due, a mark otherwise
    /// (§6.3). A run that
    /// finished without opening an epoch writes an open and its closing
    /// checkpoint, so the device clock moves. The closing record is in the
    /// outbox before anything is sent; a cancelled run does not send it,
    /// the next run's first upload does.
    pub fn finish(&mut self, end: RunEnd, now_ms: i64) -> Result<()> {
        if !self.in_epoch() {
            if end == RunEnd::Cancelled {
                return self.upload_unless_cancelled();
            }
            self.start(now_ms)?;
        }
        let due = self.seal_due(now_ms);
        let kind = self.writer_mut()?.closing_kind(due, end);
        self.checkpoint(kind, true, now_ms)?;
        self.upload_unless_cancelled()
    }

    /// Whether the seal clock (the newest seal, or the enrolment while there
    /// is none) is older than the configured interval.
    fn seal_due(&self, now_ms: i64) -> bool {
        let enrolled = self
            .directory
            .as_ref()
            .and_then(|d| d.device(&self.device))
            .map_or(now_ms, |e| e.enrolled_at_ms);
        seal_due(
            self.state.newest_seal_wall_ms,
            enrolled,
            self.config.seal_every_ms,
            now_ms,
        )
    }

    fn upload_unless_cancelled(&mut self) -> Result<()> {
        if self.cancelled() {
            return Ok(());
        }
        match self.upload() {
            Err(Error::Cancelled) => Ok(()),
            other => other,
        }
    }

    /// Seals and uploads a file as a blob, to completion, and returns the
    /// reference the entry naming it carries (§7). The file is read twice
    /// from `file`; it is completed only if the sealing pass recomputes the
    /// same `h`. `source_hash` is the caller's own name for the file (Signal's
    /// plaintext hash), kept with the progress for [`DeviceWriter::pending_blob`].
    ///
    /// The progress is persisted chunk by chunk. Offered the same file again
    /// after an interruption, even by a new process, the upload continues
    /// under the same id and `BS` from the next chunk; one the vault dropped
    /// meanwhile, or a refused one, starts over under a new id and `BS`. A
    /// completed blob is kept until an appended entry names it: offered
    /// again before that, it is returned without sending anything.
    pub fn put_blob<F: Read + Seek>(
        &mut self,
        file: &mut F,
        source_hash: &[u8],
    ) -> Result<BlobRef> {
        let size = file
            .seek(SeekFrom::End(0))
            .map_err(|e| Error::io("blob source", e))?;
        let h = hash_file(file, size)?;
        let n = chunk_count(size)?;
        if let Some((id, bs, hc)) = self.completed(&h, size) {
            return Ok(BlobRef::new(id, bs, h, hc, size, n)?);
        }
        let mut last_err = None;
        let mut resume = self.resumable(&h, size);
        for _ in 0..BLOB_ATTEMPTS {
            let r = match resume.take() {
                Some(r) => r,
                None => {
                    let id: [u8; 16] = os_random();
                    let bs = Key::from_bytes(os_random());
                    self.begin_progress(&id, &bs, &h, source_hash, size, n)?;
                    Resume {
                        id,
                        bs,
                        start: 0,
                        sent: Vec::new(),
                    }
                }
            };
            let (id, bs) = (r.id, r.bs.clone());
            match self.upload_blob(file, size, n, &bs, &id, &h, Some(&r)) {
                Ok(Upload::Done(hc)) => {
                    if let Some(p) = self.state.blob.as_mut() {
                        p.next_chunk = n;
                        p.completed = Some(b64url_encode(&hc));
                    }
                    self.save_state()?;
                    return Ok(BlobRef::new(id, bs, h, hc, size, n)?);
                }
                Ok(Upload::Dropped) => {}
                Err(e @ (Error::Vault { status: 422, .. } | Error::Protocol(_))) => {
                    last_err = Some(e)
                }
                Err(e @ Error::Format(_)) => {
                    // The file changed between the reads: nothing to resume.
                    self.state.blob = None;
                    self.save_state()?;
                    return Err(e);
                }
                Err(e) => return Err(self.after_cancel(e)),
            }
        }
        self.state.blob = None;
        self.save_state()?;
        Err(last_err.unwrap_or_else(|| {
            Error::Protocol("the vault dropped every attempt at this blob".into())
        }))
    }

    /// [`DeviceWriter::put_blob`] with the blob secret and id given, one
    /// attempt and no progress kept; for deterministic fixtures and tests.
    pub fn put_blob_with<F: Read + Seek>(
        &mut self,
        file: &mut F,
        bs: Key,
        id: [u8; 16],
    ) -> Result<BlobRef> {
        let size = file
            .seek(SeekFrom::End(0))
            .map_err(|e| Error::io("blob source", e))?;
        let h = hash_file(file, size)?;
        let n = chunk_count(size)?;
        match self.upload_blob(file, size, n, &bs, &id, &h, None)? {
            Upload::Done(hc) => Ok(BlobRef::new(id, bs, h, hc, size, n)?),
            Upload::Dropped => Err(Error::Protocol(
                "the vault does not hold the chunks it stored".into(),
            )),
        }
    }

    /// The unfinished upload, or the completed one no entry names yet.
    pub fn pending_blob(&self) -> Option<PendingBlob> {
        let p = self.state.blob.as_ref()?;
        Some(PendingBlob {
            id: hex_decode(&p.id).ok()?.try_into().ok()?,
            plaintext_hash: b64url_decode(&p.plaintext_hash).ok()?.try_into().ok()?,
            source_hash: hex_decode(&p.source_hash).ok()?,
            size: p.size,
            chunk_count: p.chunk_count,
            next_chunk: p.next_chunk,
        })
    }

    /// The id, `BS` and `HC` of the persisted upload if the vault completed
    /// it and it is of this file.
    fn completed(&self, h: &[u8; 128], size: u64) -> Option<(BlobId, Key, [u8; 128])> {
        let hc = self.state.blob.as_ref()?.completed.as_deref()?;
        let hc = b64url_decode(hc).ok()?.try_into().ok()?;
        let r = self.resumable(h, size)?;
        Some((r.id, r.bs, hc))
    }

    /// Where the persisted upload resumes, if it is of this file and its
    /// secret opens under a key this writer holds. An upload that has sent a
    /// chunk but kept no hashes of it (an earlier version's) starts over.
    fn resumable(&self, h: &[u8; 128], size: u64) -> Option<Resume> {
        let p = self.state.blob.as_ref()?;
        let pending = self.pending_blob()?;
        if pending.plaintext_hash != *h || pending.size != size {
            return None;
        }
        let sealed = b64url_decode(&p.sealed_secret).ok()?;
        let plain = open_local(self.key(p.generation)?, BLOB_SECRET, &pending.id, &sealed).ok()?;
        let bs: [u8; 64] = plain.as_slice().try_into().ok()?;
        let sent = p
            .sent
            .iter()
            .map(|s| b64url_decode(s).ok()?.try_into().ok())
            .collect::<Option<Vec<[u8; 128]>>>()?;
        if p.completed.is_none() && sent.len() != usize::from(p.next_chunk > 0) + 1 {
            return None;
        }
        Some(Resume {
            id: pending.id,
            bs: Key::from_bytes(bs),
            start: p.next_chunk,
            sent,
        })
    }

    /// Persists a fresh upload's progress before its first chunk.
    fn begin_progress(
        &mut self,
        id: &BlobId,
        bs: &Key,
        h: &[u8; 128],
        source_hash: &[u8],
        size: u64,
        n: u32,
    ) -> Result<()> {
        let generation = self
            .writer
            .as_ref()
            .and_then(Writer::position)
            .map(|p| p.generation)
            .filter(|g| self.key(*g).is_some())
            .or_else(|| self.keys.iter().map(ReaderKey::generation).max())
            .ok_or_else(|| Error::WriterStopped("the read key holds no generation key".into()))?;
        let sealed = seal_local(
            self.key(generation).expect("a held generation"),
            BLOB_SECRET,
            id,
            bs.as_bytes(),
        );
        self.state.blob = Some(BlobProgress {
            id: hex_encode(id),
            generation,
            sealed_secret: b64url_encode(&sealed),
            plaintext_hash: b64url_encode(h),
            source_hash: hex_encode(source_hash),
            size,
            chunk_count: n,
            next_chunk: 0,
            sent: Vec::new(),
            completed: None,
        });
        self.save_state()
    }

    /// Seals every chunk and uploads those from `resume.start` on; the one
    /// before it, stored by an earlier attempt, is sent again to learn
    /// whether the vault still holds the upload. Before a chunk is sent, the
    /// hashes of it and of the one before are persisted with the progress;
    /// a resumed upload whose chunks seal to other bytes than those hashes
    /// sends nothing and starts over. Without `resume`, nothing is persisted.
    #[allow(clippy::too_many_arguments)]
    fn upload_blob<F: Read + Seek>(
        &mut self,
        file: &mut F,
        size: u64,
        n: u32,
        bs: &Key,
        id: &[u8; 16],
        h: &[u8; 128],
        resume: Option<&Resume>,
    ) -> Result<Upload> {
        let start = resume.map_or(0, |r| r.start);
        file.seek(SeekFrom::Start(0))
            .map_err(|e| Error::io("blob source", e))?;
        let mut again = h2_stream();
        let mut hc = h2_stream();
        let mut read = 0u64;
        let mut complete = false;
        let mut previous: Option<[u8; 128]> = None;
        for i in 0..n {
            let len = chunk_len(size, i)?;
            let mut chunk = vec![0u8; len];
            let from_file = (size - read).min(len as u64) as usize;
            file.read_exact(&mut chunk[..from_file])
                .map_err(|e| Error::io("blob source", e))?;
            again.update(&chunk[..from_file]);
            read += from_file as u64;
            let sealed = seal_chunk(bs, id, h, i, n, &chunk)?;
            let sealed_hash = h2(&sealed);
            hc.update(&sealed);
            let before = std::mem::replace(&mut previous, Some(sealed_hash));
            if complete || i + 1 < start {
                continue;
            }
            // The chunks an earlier attempt may have sent: the same bytes, or
            // nothing goes out.
            if let Some(r) = resume.filter(|r| r.start > 0 || !r.sent.is_empty()) {
                let k = (i + 1 - r.start.max(1)) as usize;
                if i <= r.start && r.sent.get(k).is_some_and(|s| *s != sealed_hash) {
                    return Ok(Upload::Dropped);
                }
            }
            self.check_cancel()?;
            let probe = i + 1 == start;
            if resume.is_some() && !probe && !complete {
                if let Some(p) = self.state.blob.as_mut() {
                    p.next_chunk = i;
                    p.sent = before
                        .iter()
                        .chain([&sealed_hash])
                        .map(|x| b64url_encode(x))
                        .collect();
                }
                self.save_state()?;
            }
            match self.store.put_chunk(&self.device, id, i, &sealed)? {
                ChunkAnswer::Stored(_) if probe => return Ok(Upload::Dropped),
                ChunkAnswer::Stored(s) | ChunkAnswer::AlreadyStored(s) if s == sealed_hash => {}
                ChunkAnswer::BlobComplete => complete = true,
                _ => {
                    return Err(Error::Protocol(format!(
                        "chunk {i} of blob {} is stored with other bytes",
                        hex_encode(id)
                    )));
                }
            }
        }
        if again.finish() != *h {
            return Err(Error::Format(FormatError::Rule(
                "the file changed between the two reads; the blob is not completed",
            )));
        }
        let hc = hc.finish();
        let info = match self.store.complete_blob(id, n, &hc) {
            Err(Error::Vault {
                status: 422, code, ..
            }) if code == "chunk_missing" && start > 0 => {
                return Ok(Upload::Dropped);
            }
            other => other?,
        };
        if info.ciphertext_hash != hc || info.chunk_count != n {
            return Err(Error::Protocol(
                "the store completed the blob with another hash".into(),
            ));
        }
        Ok(Upload::Done(hc))
    }

    /// Uploads every complete batch the store does not hold yet. A refusal
    /// whose head is a point of the outbox history resumes after it; any
    /// other head is [`Error::ForeignHead`]. A transport error leaves the
    /// outbox as it is, for the same bytes to be sent again.
    pub fn upload(&mut self) -> Result<()> {
        let mut setbacks = 0;
        loop {
            let ends: Vec<usize> = (self.state.acked..self.outbox.len())
                .filter(|&i| Header::parse(&self.outbox[i]).is_ok_and(|h| h.kind.is_checkpoint()))
                .collect();
            let Some(&end) = ends.first() else {
                return Ok(());
            };
            self.check_cancel()?;
            let batch = self.outbox[self.state.acked..=end].to_vec();
            let answer = self
                .store
                .append_batch(&self.device, &batch)
                .map_err(|e| self.after_cancel(e))?;
            let (_, history) = recompute(&self.outbox, &self.tenant, &self.device)?;
            let acked = match answer {
                BatchAnswer::Stored(head) => {
                    let at = head
                        .and_then(|h| h.point())
                        .and_then(|p| history.iter().position(|q| *q == p));
                    match at {
                        Some(i) if i >= end => i + 1,
                        _ => return Err(foreign(head)),
                    }
                }
                BatchAnswer::Refused(head) => {
                    match on_refusal(&history, head.and_then(|h| h.point())) {
                        Refusal::ResumeAfter(pos) => {
                            history
                                .iter()
                                .position(|q| q.pos == pos)
                                .expect("on_refusal resumes only on own history")
                                + 1
                        }
                        Refusal::Alarm => return Err(foreign(head)),
                    }
                }
            };
            if acked <= self.state.acked {
                // A head behind what the store already confirmed: resend once
                // from there; a store that keeps doing it lies about its head.
                setbacks += 1;
                if setbacks > 1 {
                    return Err(Error::Protocol(
                        "the store keeps naming a head that does not let this writer continue"
                            .into(),
                    ));
                }
            }
            self.state.acked = acked;
            if let Some(l) = self.state.learned.as_mut() {
                // Records sent again are learned again, as repeats.
                *l = (*l).min(acked);
            }
            self.save_state()?;
            self.trim()?;
        }
    }

    fn fail_for_generation(&mut self, active: u32, now_ms: i64) -> Result<()> {
        if !self.in_epoch() {
            self.open_epoch(now_ms)?;
        }
        self.state.last_import = ImportResult::Failed as i32;
        self.checkpoint(Kind::Seal, true, now_ms)?;
        self.state.waiting_for_generation = Some(active);
        self.save_state()?;
        self.upload()?;
        Err(Error::NoKeyForGeneration { generation: active })
    }

    /// Ends the current generation with a final seal (§10.1, a generation
    /// change), opening an epoch for it if the last one ended in a mark.
    fn close_with_seal(&mut self, now_ms: i64) -> Result<()> {
        let pos = self.writer.as_ref().and_then(Writer::position);
        match pos {
            Some(p) if !p.is_final => self.checkpoint(Kind::Seal, true, now_ms)?,
            Some(p) if p.final_is_seal => {}
            _ => {
                self.open_epoch(now_ms)?;
                self.checkpoint(Kind::Seal, true, now_ms)?;
            }
        }
        self.upload()
    }

    fn open_epoch(&mut self, now_ms: i64) -> Result<()> {
        let pin = self.pin()?;
        let software = self.config.software.clone();
        let rec = self.writer_mut()?.open(now_ms, &software, pin)?;
        self.push(rec)?;
        self.opened_here = true;
        self.seal_first = self.writer.as_ref().is_some_and(Writer::unsealed);
        Ok(())
    }

    fn checkpoint(&mut self, kind: Kind, is_final: bool, now_ms: i64) -> Result<()> {
        if kind == Kind::Seal {
            // A seal's hash-based signatures cannot be made with a device
            // secret that does not hold together.
            self.signer.check()?;
        }
        let input = self.input(now_ms);
        let rec = self.writer_mut()?.checkpoint(kind, is_final, input)?;
        self.push(rec)?;
        if kind == Kind::Seal {
            self.seal_first = false;
            self.state.newest_seal_wall_ms = Some(now_ms);
            self.save_state()?;
        }
        Ok(())
    }

    fn input(&self, now_ms: i64) -> CheckpointInput {
        CheckpointInput {
            wall_time_ms: now_ms,
            directory: self.directory.as_ref().map_or(
                Pin {
                    version: 0,
                    body_hash: [0; 128],
                },
                |d| d.pin,
            ),
            source_as_of_ms: self.state.source_as_of_ms,
            last_import: ImportResult::try_from(self.state.last_import)
                .unwrap_or(ImportResult::None),
        }
    }

    fn pin(&self) -> Result<Pin> {
        self.directory
            .as_ref()
            .map(|d| d.pin)
            .ok_or_else(|| Error::WriterStopped("no directory seen yet".into()))
    }

    fn key(&self, generation: u32) -> Option<&ReaderKey> {
        self.keys.iter().find(|k| k.generation() == generation)
    }

    fn writer_mut(&mut self) -> Result<&mut Writer> {
        self.writer
            .as_mut()
            .ok_or_else(|| Error::WriterStopped("no stream position yet: call start".into()))
    }

    fn in_epoch(&self) -> bool {
        self.writer.as_ref().is_some_and(Writer::in_epoch)
    }

    fn since_checkpoint(&self) -> usize {
        self.outbox
            .iter()
            .rev()
            .take_while(|r| Header::parse(r).is_ok_and(|h| !h.kind.is_checkpoint()))
            .count()
    }

    fn pending_bytes(&self) -> usize {
        self.outbox[self.state.acked..].iter().map(Vec::len).sum()
    }

    /// Appends a finished record to the outbox and syncs it to disk.
    fn push(&mut self, rec: Vec<u8>) -> Result<()> {
        let mut frame = Vec::with_capacity(rec.len() + 5);
        segment::encode(&Served::Record(rec.clone()), &mut frame);
        let path = self.dir.join(OUTBOX);
        if let Err(e) = self
            .outbox_file
            .write_all(&frame)
            .and_then(|_| self.outbox_file.sync_data())
        {
            // The in-memory writer is ahead of the disk now: rebuild it from
            // what the outbox holds, as the core requires.
            self.writer = None;
            return Err(Error::io(path, e));
        }
        self.outbox.push(rec);
        Ok(())
    }

    fn rebuild_writer(&mut self) -> Result<()> {
        let first = Header::parse(&self.outbox[0])?;
        let (pos, _) = recompute(&self.outbox, &self.tenant, &self.device)?;
        let generation = pos.map_or(first.generation, |p| p.generation);
        let rk = self.key(generation).cloned().ok_or_else(|| {
            Error::WriterStopped(format!(
                "the outbox is in generation {generation}, the read key has no key for it"
            ))
        })?;
        self.writer = Some(Writer::new(
            self.tenant,
            self.signer.clone(),
            &rk,
            &self.outbox,
        )?);
        Ok(())
    }

    /// Drops the outbox's stored (and, when kept, learned) prefix up to the
    /// newest open the store holds before which no entry stands unsealed:
    /// history before it is no longer needed to judge a head, and what
    /// stands unsealed is still recomputed from what is left.
    fn trim(&mut self) -> Result<()> {
        let kept = self.state.learned.unwrap_or(self.state.acked);
        let limit = self
            .state
            .acked
            .min(kept)
            .min(self.outbox.len().saturating_sub(1));
        let mut unsealed = false;
        let mut cut = None;
        for (i, r) in self.outbox.iter().enumerate().take(limit + 1) {
            let kind = Header::parse(r)?.kind;
            if i >= 1 && kind == Kind::Open && !unsealed {
                cut = Some(i);
            }
            unsealed = stands_unsealed(unsealed, kind);
        }
        let Some(cut) = cut else {
            return Ok(());
        };
        let rest = self.outbox.split_off(cut);
        let mut bytes = Vec::new();
        for r in &rest {
            segment::encode(&Served::Record(r.clone()), &mut bytes);
        }
        let path = self.dir.join(OUTBOX);
        write_atomic_here(&self.dir, &path, &bytes)?;
        self.outbox = rest;
        self.state.acked -= cut;
        if let Some(l) = self.state.learned.as_mut() {
            *l -= cut;
        }
        self.save_state()?;
        self.outbox_file = OpenOptions::new()
            .append(true)
            .open(&path)
            .map_err(|e| Error::io(&path, e))?;
        Ok(())
    }

    fn refresh_directory(&mut self) -> Result<()> {
        let have = self.directory.as_ref().map_or(0, |d| d.pin.version);
        let latest = match current_version(self.store) {
            Ok(v) => v.unwrap_or(0),
            // Not reachable: continue under the highest version seen.
            Err(Error::Transport(_)) => return Ok(()),
            Err(e) => return Err(e),
        };
        if latest <= have {
            return Ok(());
        }
        let fetched = fetch_versions(self.store, &self.oa, self.directory.as_ref(), have, latest)?;
        if let Some((d, bytes)) = fetched.into_iter().last() {
            write_atomic_here(&self.dir, &self.dir.join(DIRECTORY_FILE), &bytes)?;
            self.directory = Some(d);
        }
        Ok(())
    }

    fn save_state(&self) -> Result<()> {
        let bytes = serde_json::to_vec(&self.state).expect("serializable");
        write_atomic_here(&self.dir, &self.dir.join(STATE), &bytes)
    }
}

fn foreign(head: Option<StoredHead>) -> Error {
    match head {
        Some(h) => Error::ForeignHead(Box::new(h)),
        None => {
            Error::Protocol("the store refused the batch and holds nothing of this stream".into())
        }
    }
}

fn hash_file<F: Read + Seek>(file: &mut F, size: u64) -> Result<[u8; 128]> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| Error::io("blob source", e))?;
    let mut h = h2_stream();
    let mut buf = vec![0u8; CHUNK as usize];
    let mut left = size;
    while left > 0 {
        let n = buf.len().min(left as usize);
        file.read_exact(&mut buf[..n])
            .map_err(|e| Error::io("blob source", e))?;
        h.update(&buf[..n]);
        left -= n as u64;
    }
    Ok(h.finish())
}

/// Atomic replace inside the state directory (temp file beside the target).
fn write_atomic_here(dir: &Path, path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("state")
    ));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| Error::io(&tmp, e))?;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|e| Error::io(&tmp, e))?;
    }
    fs::rename(&tmp, path).map_err(|e| Error::io(path, e))?;
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| Error::io(dir, e))
}
