//! The folder vault: a tenant as a plain folder (spec/api/folder-vault.md).
//!
//! It answers like the vault: a batch is stored whole or not at all, an
//! exact repeat counts as stored, a refusal names the stored head, statements
//! take the next version only. Writes hold an exclusive `flock` on
//! `inkluse-store.json`; reads take no lock and see only frames under a
//! checkpoint.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use inkluse_core::blob::{CHUNK, CHUNK_OVERHEAD, MAX_CHUNKS};
use inkluse_core::chain::t_next;
use inkluse_core::directory::VerifiedDirectory;
use inkluse_core::h2;
use inkluse_core::keys::{DeviceId, OwnerAnchor, tenant_id};
use inkluse_core::proto;
use inkluse_core::record::{Kind, Position, Record, Tombstone};
use inkluse_core::statement::{self, DIRECTORY, PURGE, REDACTION};
use inkluse_core::stream::{Head, Rules, SignatureCheck, Stored, apply_batch};
use inkluse_core::text::{hex_decode, hex_encode};
use serde::{Deserialize, Serialize};

use super::segment;
use super::{
    BatchAnswer, BlobId, BlobInfo, BlobPage, ChunkAnswer, RecordPage, Served, StatementRef, Store,
    StoredHead, StreamSummary, TenantSummary,
};
use crate::error::{Error, Result};
use crate::rules::{continues, h2_stream};

/// `(device, gen, epoch)` of one segment.
type SegmentKey = (DeviceId, u32, u32);

const META: &str = "inkluse-store.json";
const FORMAT: &str = "inkluse-folder-1";

#[derive(Serialize, Deserialize)]
struct Meta {
    format: String,
    owner_anchor: String,
}

/// How a folder vault treats redaction statements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderMode {
    /// Like the vault: a stored redaction is applied at once, and a revoked
    /// device's batches are refused.
    Vault,
    /// A mirror: redactions are stored but applied only by
    /// [`FolderStore::apply_redactions`]; a revoked device's records are kept up
    /// to its last valid seal.
    Mirror,
}

pub struct FolderStore {
    root: PathBuf,
    oa: OwnerAnchor,
    mode: FolderMode,
    /// Verified directory versions, oldest first; refreshed when a pin or a
    /// version is missing (another process may have written one).
    directories: Mutex<Vec<VerifiedDirectory>>,
}

/// A device's last epoch as stored: its frames under the last checkpoint.
struct Tail {
    path: PathBuf,
    /// Byte length of the counted frames.
    counted_len: usize,
    head: Head,
}

impl FolderStore {
    /// Creates the layout for the tenant anchored at `oa`; an existing store
    /// of the same tenant is opened.
    pub fn create(root: impl Into<PathBuf>, oa: &OwnerAnchor, mode: FolderMode) -> Result<Self> {
        let root = root.into();
        let meta = root.join(META);
        if !meta.exists() {
            fs::create_dir_all(root.join("incoming")).map_err(|e| Error::io(&root, e))?;
            let body = serde_json::to_vec(&Meta {
                format: FORMAT.into(),
                owner_anchor: hex_encode(oa),
            })
            .expect("serializable");
            write_atomic(&root, &meta, &body)?;
        }
        let store = Self::open(root, mode)?;
        if store.oa != *oa {
            return Err(Error::Protocol(
                "the folder holds another tenant's store".into(),
            ));
        }
        Ok(store)
    }

    pub fn open(root: impl Into<PathBuf>, mode: FolderMode) -> Result<Self> {
        let root = root.into();
        let meta_path = root.join(META);
        let bytes = fs::read(&meta_path).map_err(|e| Error::io(&meta_path, e))?;
        let meta: Meta =
            serde_json::from_slice(&bytes).map_err(|e| Error::Protocol(format!("{META}: {e}")))?;
        if meta.format != FORMAT {
            return Err(Error::Protocol(format!(
                "{META}: format {} is not {FORMAT}",
                meta.format
            )));
        }
        let oa: OwnerAnchor = hex_decode(&meta.owner_anchor)?
            .try_into()
            .map_err(|_| Error::Protocol(format!("{META}: owner anchor is not 64 bytes")))?;
        fs::create_dir_all(root.join("incoming")).map_err(|e| Error::io(&root, e))?;
        Ok(FolderStore {
            root,
            oa,
            mode,
            directories: Mutex::new(Vec::new()),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Applies every stored redaction: named entries become tombstones, named
    /// blobs are deleted. The caller has verified the statements (all three
    /// owner signatures against the anchor, spec §8); this only rewrites.
    /// Returns how many frames were replaced and blobs deleted.
    pub fn apply_redactions(&self) -> Result<(usize, usize)> {
        let _lock = self.lock()?;
        let mut frames = 0;
        let mut blobs = 0;
        for st in self.redaction_statements()? {
            let r = decode_redaction(&st)?;
            let (f, b) = self.apply_redaction_body(&r, false)?;
            frames += f;
            blobs += b;
        }
        Ok((frames, blobs))
    }

    /// Files outside the layout, which a reader reports and otherwise ignores.
    pub fn unexpected_files(&self) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        for entry in read_dir_sorted(&self.root)? {
            let name = file_name(&entry);
            match name.as_str() {
                META | "incoming" => {}
                "statements" => {
                    for class in read_dir_sorted(&entry)? {
                        for name in read_dir_sorted(&class)? {
                            for v in read_dir_sorted(&name)? {
                                if parse_padded(&file_name(&v), ".stmt", 20).is_none() {
                                    out.push(v);
                                }
                            }
                        }
                    }
                }
                "streams" => {
                    for dev in read_dir_sorted(&entry)? {
                        if parse_device(&file_name(&dev)).is_none() {
                            out.push(dev);
                            continue;
                        }
                        for g in read_dir_sorted(&dev)? {
                            if parse_padded(&file_name(&g), "", 10).is_none() {
                                out.push(g);
                                continue;
                            }
                            for e in read_dir_sorted(&g)? {
                                if parse_padded(&file_name(&e), ".seg", 10).is_none() {
                                    out.push(e);
                                }
                            }
                        }
                    }
                }
                "blobs" => {
                    for pre in read_dir_sorted(&entry)? {
                        for b in read_dir_sorted(&pre)? {
                            let n = file_name(&b);
                            let ok = n
                                .strip_suffix(".blob")
                                .and_then(parse_device)
                                .is_some_and(|id| hex_encode(&id[..1]) == file_name(&pre));
                            if !ok {
                                out.push(b);
                            }
                        }
                    }
                }
                _ => out.push(entry),
            }
        }
        Ok(out)
    }

    fn lock(&self) -> Result<File> {
        let path = self.root.join(META);
        let f = File::open(&path).map_err(|e| Error::io(&path, e))?;
        rustix::fs::flock(&f, rustix::fs::FlockOperation::LockExclusive)
            .map_err(|e| Error::io(&path, e.into()))?;
        Ok(f)
    }

    fn statement_dir(&self, class: &str, name: &str) -> PathBuf {
        self.root.join("statements").join(class).join(name)
    }

    fn statement_versions(&self, class: &str, name: &str) -> Result<Vec<u64>> {
        let dir = self.statement_dir(class, name);
        let mut v: Vec<u64> = read_dir_sorted(&dir)?
            .iter()
            .filter_map(|p| parse_padded(&file_name(p), ".stmt", 20))
            .map(u64::from)
            .collect();
        v.sort_unstable();
        Ok(v)
    }

    fn read_statement(&self, class: &str, name: &str, version: u64) -> Result<Option<Vec<u8>>> {
        let p = self
            .statement_dir(class, name)
            .join(format!("{version:020}.stmt"));
        match fs::read(&p) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::io(&p, e)),
        }
    }

    /// Every directory version, verified, oldest first.
    fn directories(&self) -> Result<std::sync::MutexGuard<'_, Vec<VerifiedDirectory>>> {
        let mut cache = self.directories.lock().expect("not poisoned");
        let versions = self.statement_versions(DIRECTORY, "main")?;
        if versions.len() != cache.len() {
            let mut out = Vec::with_capacity(versions.len());
            for (i, v) in versions.iter().enumerate() {
                if *v != i as u64 + 1 {
                    return Err(Error::Protocol(format!(
                        "directory version {} is missing",
                        i + 1
                    )));
                }
                let bytes = self
                    .read_statement(DIRECTORY, "main", *v)?
                    .ok_or_else(|| Error::Protocol("directory version vanished".into()))?;
                let st = decode_statement(&bytes)?;
                let d = VerifiedDirectory::verify(&st, &self.oa)?;
                if let Some(prev) = out.last() {
                    VerifiedDirectory::check_successor(prev, &d)?;
                }
                out.push(d);
            }
            *cache = out;
        }
        Ok(cache)
    }

    fn redaction_statements(&self) -> Result<Vec<proto::Statement>> {
        let mut out = Vec::new();
        for n in 1.. {
            match self.read_statement(REDACTION, &n.to_string(), 1)? {
                Some(b) => out.push(decode_statement(&b)?),
                None => break,
            }
        }
        Ok(out)
    }

    fn device_dir(&self, device: &DeviceId) -> PathBuf {
        self.root.join("streams").join(hex_encode(device))
    }

    fn segment_path(&self, device: &DeviceId, generation: u32, epoch: u32) -> PathBuf {
        self.device_dir(device)
            .join(format!("{generation:010}"))
            .join(format!("{epoch:010}.seg"))
    }

    /// The `(gen, epoch)` of every segment of a device, in order.
    fn segments(&self, device: &DeviceId) -> Result<Vec<(u32, u32)>> {
        let mut out = Vec::new();
        for g in read_dir_sorted(&self.device_dir(device))? {
            let Some(generation) = parse_padded(&file_name(&g), "", 10) else {
                continue;
            };
            for e in read_dir_sorted(&g)? {
                if let Some(epoch) = parse_padded(&file_name(&e), ".seg", 10) {
                    out.push((generation, epoch));
                }
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    fn devices(&self) -> Result<Vec<DeviceId>> {
        Ok(read_dir_sorted(&self.root.join("streams"))?
            .iter()
            .filter_map(|p| parse_device(&file_name(p)))
            .collect())
    }

    /// The frames of one segment that lie under a checkpoint, and their length.
    fn counted_frames(&self, path: &Path) -> Result<(Vec<Served>, usize)> {
        let bytes = fs::read(path).map_err(|e| Error::io(path, e))?;
        let (frames, _) = segment::decode(&bytes, &path.display().to_string())?;
        let mut counted = 0;
        let mut len = 0;
        let mut offset = 0;
        for (i, f) in frames.iter().enumerate() {
            offset += 5 + match f {
                Served::Record(r) => r.len(),
                Served::Tombstone(_) => inkluse_core::record::TOMBSTONE_LEN,
            };
            if f.header()?.kind.is_checkpoint() {
                counted = i + 1;
                len = offset;
            }
        }
        let mut frames = frames;
        frames.truncate(counted);
        Ok((frames, len))
    }

    fn tail(&self, device: &DeviceId) -> Result<Option<Tail>> {
        let Some(&(generation, epoch)) = self.segments(device)?.last() else {
            return Ok(None);
        };
        let path = self.segment_path(device, generation, epoch);
        let (frames, counted_len) = self.counted_frames(&path)?;
        let Some(head) = head_of(&frames)? else {
            return Ok(None);
        };
        Ok(Some(Tail {
            path,
            counted_len,
            head,
        }))
    }

    fn stored_rh_at(&self, device: &DeviceId, pos: &Position) -> Result<Option<[u8; 128]>> {
        let path = self.segment_path(device, pos.generation, pos.epoch);
        if !path.exists() {
            return Ok(None);
        }
        let (frames, _) = self.counted_frames(&path)?;
        frames.get(pos.seq as usize).map(Served::rh).transpose()
    }

    fn apply_redaction_body(&self, r: &proto::Redaction, check: bool) -> Result<(usize, usize)> {
        let mut by_segment: BTreeMap<SegmentKey, Vec<(u32, [u8; 128])>> = BTreeMap::new();
        for t in &r.targets {
            let device: DeviceId =
                t.device.as_ref().try_into().map_err(|_| {
                    Error::Protocol("redaction target device is not 16 bytes".into())
                })?;
            let body_hash: [u8; 128] = t.body_hash.as_ref().try_into().map_err(|_| {
                Error::Protocol("redaction target body hash is not 128 bytes".into())
            })?;
            by_segment
                .entry((device, t.r#gen, t.epoch))
                .or_default()
                .push((t.seq, body_hash));
        }
        let mut replaced = 0;
        for ((device, generation, epoch), targets) in by_segment {
            let path = self.segment_path(&device, generation, epoch);
            let (mut frames, _) = if path.exists() {
                self.counted_frames(&path)?
            } else {
                (Vec::new(), 0)
            };
            let mut changed = false;
            for (seq, body_hash) in targets {
                let Some(frame) = frames.get_mut(seq as usize) else {
                    if check {
                        return Err(Error::Vault {
                            status: 422,
                            code: "redaction_mismatch".into(),
                            detail: Some("a target names no stored record".into()),
                        });
                    }
                    continue;
                };
                match frame {
                    Served::Record(rec) => {
                        let parsed = Record::parse(rec)?;
                        if parsed.header.kind != Kind::Entry
                            || h2(&rec[inkluse_core::record::HEADER_LEN..]) != body_hash
                        {
                            if check {
                                return Err(Error::Vault {
                                    status: 422,
                                    code: "redaction_mismatch".into(),
                                    detail: Some("a target is no entry or has another body".into()),
                                });
                            }
                            continue;
                        }
                        *frame = Served::Tombstone(Tombstone::of(rec)?);
                        changed = true;
                        replaced += 1;
                    }
                    Served::Tombstone(t) => {
                        if check && *t.body_hash() != body_hash {
                            return Err(Error::Vault {
                                status: 422,
                                code: "redaction_mismatch".into(),
                                detail: Some("a target has another body".into()),
                            });
                        }
                    }
                }
            }
            if changed {
                let mut out = Vec::new();
                for f in &frames {
                    segment::encode(f, &mut out);
                }
                write_atomic(&self.root, &path, &out)?;
            }
        }
        let mut deleted = 0;
        for id in &r.blob_ids {
            let Ok(id) = <BlobId>::try_from(id.as_ref()) else {
                continue;
            };
            let p = self.blob_path(&id);
            if p.exists() {
                fs::remove_file(&p).map_err(|e| Error::io(&p, e))?;
                deleted += 1;
            }
        }
        Ok((replaced, deleted))
    }

    fn blob_path(&self, id: &BlobId) -> PathBuf {
        let hex = hex_encode(id);
        self.root
            .join("blobs")
            .join(&hex[..2])
            .join(format!("{hex}.blob"))
    }

    fn chunk_dir(&self, id: &BlobId) -> PathBuf {
        self.root
            .join("incoming")
            .join(format!("{}.chunks", hex_encode(id)))
    }

    fn summary_of(&self, device: &DeviceId) -> Result<StreamSummary> {
        let mut newest_mark = None;
        let mut newest_seal = None;
        let segments = self.segments(device)?;
        for &(g, e) in segments.iter().rev() {
            let (frames, _) = self.counted_frames(&self.segment_path(device, g, e))?;
            for f in frames.iter().rev() {
                if let Served::Record(r) = f {
                    match f.header()?.kind {
                        Kind::Mark if newest_mark.is_none() => newest_mark = Some(r.clone()),
                        Kind::Seal if newest_seal.is_none() => newest_seal = Some(r.clone()),
                        _ => {}
                    }
                }
            }
            if newest_mark.is_some() && newest_seal.is_some() {
                break;
            }
        }
        let newest_open = match segments.last() {
            Some(&(g, e)) => match self
                .counted_frames(&self.segment_path(device, g, e))?
                .0
                .first()
            {
                Some(f @ Served::Record(r)) if f.header()?.kind == Kind::Open => Some(r.clone()),
                _ => None,
            },
            None => None,
        };
        Ok(StreamSummary {
            device: *device,
            head: self.tail(device)?.map(|t| stored_head(&t.head)),
            newest_mark,
            newest_seal,
            newest_open,
        })
    }
}

impl Store for FolderStore {
    fn owner_anchor(&self) -> &OwnerAnchor {
        &self.oa
    }

    fn location(&self) -> String {
        self.root.display().to_string()
    }

    fn list_statements(&self, class: &str) -> Result<Vec<StatementRef>> {
        let mut out = Vec::new();
        for name in read_dir_sorted(&self.root.join("statements").join(class))? {
            let name = file_name(&name);
            if let Some(&version) = self.statement_versions(class, &name)?.last() {
                out.push(StatementRef {
                    class: class.to_string(),
                    name,
                    version,
                });
            }
        }
        Ok(out)
    }

    fn get_statement(
        &self,
        class: &str,
        name: &str,
        version: Option<u64>,
    ) -> Result<Option<Vec<u8>>> {
        let version = match version {
            Some(v) => v,
            None => match self.statement_versions(class, name)?.last() {
                Some(v) => *v,
                None => return Ok(None),
            },
        };
        self.read_statement(class, name, version)
    }

    fn put_statement(&self, bytes: &[u8]) -> Result<()> {
        let st = decode_statement(bytes)?;
        statement::check_envelope(&st.statement_class, &st.name, st.version)?;
        if st.tenant.as_ref() != tenant_id(&self.oa) {
            return Err(Error::Vault {
                status: 400,
                code: "statement_mismatch".into(),
                detail: Some("the statement names another tenant".into()),
            });
        }
        let _lock = self.lock()?;
        let current = self
            .statement_versions(&st.statement_class, &st.name)?
            .last()
            .copied()
            .unwrap_or(0);
        if let Some(stored) = self.read_statement(&st.statement_class, &st.name, st.version)? {
            if stored == bytes {
                return Ok(());
            }
        }
        if st.version != current + 1 {
            return Err(Error::Vault {
                status: 409,
                code: "version_conflict".into(),
                detail: Some(format!("current version is {current}")),
            });
        }
        let mut redaction = None;
        match st.statement_class.as_str() {
            DIRECTORY => {
                let d = VerifiedDirectory::verify(&st, &self.oa)?;
                let dirs = self.directories()?;
                if let Some(prev) = dirs.last() {
                    prev.check_successor(&d)?;
                }
            }
            REDACTION => {
                let dirs = self.directories()?;
                let owner = dirs
                    .last()
                    .ok_or_else(|| Error::Protocol("a redaction before any directory".into()))?
                    .owner;
                drop(dirs);
                statement::verify_statement(&st, &owner, &tenant_id(&self.oa), false)?;
                let n = statement::redaction_number(&st.name).expect("envelope checked");
                if self
                    .read_statement(REDACTION, &(n - 1).to_string(), 1)?
                    .is_none()
                    && n > 1
                {
                    return Err(Error::Vault {
                        status: 409,
                        code: "redaction_not_next".into(),
                        detail: None,
                    });
                }
                redaction = Some(decode_redaction(&st)?);
            }
            PURGE => {
                return Err(Error::Unsupported(
                    "a folder vault has no address and takes no purge".into(),
                ));
            }
            other => {
                return Err(Error::Unsupported(format!("statement class {other}")));
            }
        }
        if let (Some(r), FolderMode::Vault) = (&redaction, self.mode) {
            // Check every target before anything changes, then apply.
            self.check_redaction(r)?;
        }
        let dir = self.statement_dir(&st.statement_class, &st.name);
        fs::create_dir_all(&dir).map_err(|e| Error::io(&dir, e))?;
        write_new(
            &self.root,
            &dir.join(format!("{:020}.stmt", st.version)),
            bytes,
        )?;
        if let (Some(r), FolderMode::Vault) = (redaction, self.mode) {
            self.apply_redaction_body(&r, false)?;
        }
        Ok(())
    }

    fn append_batch(&self, device: &DeviceId, records: &[Vec<u8>]) -> Result<BatchAnswer> {
        let batch: Vec<Served> = records.iter().cloned().map(Served::Record).collect();
        self.append_served(device, &batch)
    }

    fn append_served(&self, device: &DeviceId, batch: &[Served]) -> Result<BatchAnswer> {
        if batch.is_empty() {
            return Err(Error::Vault {
                status: 400,
                code: "invalid_request".into(),
                detail: Some("empty batch".into()),
            });
        }
        let _lock = self.lock()?;
        let tail = self.tail(device)?;
        let head = tail.as_ref().map(|t| t.head);
        let first = batch[0].header()?;
        if first.device != *device {
            return Err(Error::Format(inkluse_core::Error::Rule(
                "record names another device",
            )));
        }
        let first_pos = first.position();
        let at_stored = head.is_some_and(|h| first_pos <= h.pos);
        if at_stored {
            // A repeat is recognised by rh, which a tombstone keeps.
            let mut repeat = true;
            for s in batch {
                let pos = s.header()?.position();
                if self.stored_rh_at(device, &pos)? != Some(s.rh()?) {
                    repeat = false;
                    break;
                }
            }
            let sh = head.map(|h| stored_head(&h));
            return Ok(if repeat {
                BatchAnswer::Stored(sh)
            } else {
                BatchAnswer::Refused(sh)
            });
        }
        if !continues(head.as_ref(), &first) {
            return Ok(BatchAnswer::Refused(head.map(|h| stored_head(&h))));
        }

        let dirs = self.directories()?;
        let current = dirs.last().ok_or(Error::Vault {
            status: 422,
            code: "no_directory".into(),
            detail: Some("the tenant has no directory".into()),
        })?;
        let entry = current.device(device).ok_or(Error::Vault {
            status: 422,
            code: "device_not_active".into(),
            detail: Some("the device is not in the directory".into()),
        })?;
        if entry.revoked.is_some() && self.mode == FolderMode::Vault {
            return Err(Error::Vault {
                status: 422,
                code: "device_not_active".into(),
                detail: Some("the device is revoked".into()),
            });
        }
        let redactions = if batch.iter().any(|s| matches!(s, Served::Tombstone(_))) {
            redaction_targets(&self.redaction_statements()?)?
        } else {
            Vec::new()
        };
        let pins: Vec<_> = dirs.iter().map(|d| d.pin).collect();
        let listed = |g: u32| current.lists_generation(g);
        let pin_known = |p: &inkluse_core::record::Pin| pins.contains(p);
        let redacted = |pos: &Position, bh: &[u8; 128]| {
            redactions
                .iter()
                .any(|(d, p, h)| d == device && p == pos && h == bh)
        };
        let rules = Rules {
            tenant: tenant_id(&self.oa),
            device: *device,
            keys: entry.keys,
            signatures: SignatureCheck::Ed25519Only,
            generation_listed: &listed,
            pin_known: &pin_known,
            redacted: &redacted,
            revoked: entry.revoked,
        };
        let stored: Vec<Stored<'_>> = batch.iter().map(Served::as_stored).collect();
        let outcome = match apply_batch(head.as_ref(), &stored, &rules) {
            Ok(o) => o,
            Err(e) if self.mode == FolderMode::Mirror && entry.revoked.is_some() => {
                // What a revocation excludes is left out, not stored.
                let _ = e;
                return Ok(BatchAnswer::Stored(head.map(|h| stored_head(&h))));
            }
            Err(e) => return Err(e.into()),
        };
        drop(dirs);
        let keep = &batch[..outcome.records.len()];

        let path = self.segment_path(device, first.generation, first.epoch);
        let new_segment = first.seq == 0;
        if new_segment {
            let dir = path.parent().expect("segment has a parent");
            fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
        }
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| Error::io(&path, e))?;
        // Frames after the last checkpoint never counted: an append that did
        // not finish. Cut them before appending.
        let len = match &tail {
            Some(t) if !new_segment && t.path == path => t.counted_len,
            _ => 0,
        };
        f.set_len(len as u64).map_err(|e| Error::io(&path, e))?;
        f.seek(SeekFrom::Start(len as u64))
            .map_err(|e| Error::io(&path, e))?;
        let mut out = Vec::new();
        for s in keep {
            segment::encode(s, &mut out);
        }
        f.write_all(&out).map_err(|e| Error::io(&path, e))?;
        f.sync_all().map_err(|e| Error::io(&path, e))?;
        if new_segment {
            sync_dir(path.parent().expect("parent"))?;
            sync_dir(&self.device_dir(device))?;
        }
        Ok(BatchAnswer::Stored(Some(stored_head(&outcome.head))))
    }

    fn stream_head(&self, device: &DeviceId) -> Result<Option<StoredHead>> {
        Ok(self.tail(device)?.map(|t| stored_head(&t.head)))
    }

    fn list_records(&self, after: &str, limit: u32) -> Result<RecordPage> {
        let mut cursor = parse_cursor(after)?;
        let mut records = Vec::new();
        'devices: for device in self.devices()? {
            let from = cursor.get(&device).copied();
            for (g, e) in self.segments(&device)? {
                if from.is_some_and(|p: Position| (g, e) < (p.generation, p.epoch)) {
                    continue;
                }
                let (frames, _) = self.counted_frames(&self.segment_path(&device, g, e))?;
                for f in frames {
                    let pos = f.header()?.position();
                    if from.is_some_and(|p| pos <= p) {
                        continue;
                    }
                    if records.len() >= limit as usize {
                        break 'devices;
                    }
                    cursor.insert(device, pos);
                    records.push(f);
                }
            }
        }
        Ok(RecordPage {
            records,
            next_cursor: format_cursor(&cursor),
        })
    }

    /// A folder has no roles: the device is not checked.
    fn put_chunk(
        &self,
        _device: &DeviceId,
        blob: &BlobId,
        index: u32,
        sealed: &[u8],
    ) -> Result<ChunkAnswer> {
        if sealed.len() <= CHUNK_OVERHEAD || sealed.len() > CHUNK as usize + CHUNK_OVERHEAD {
            return Err(Error::Vault {
                status: 413,
                code: "chunk_size".into(),
                detail: None,
            });
        }
        if u64::from(index) >= MAX_CHUNKS {
            return Err(Error::Vault {
                status: 400,
                code: "invalid_request".into(),
                detail: Some("chunk index".into()),
            });
        }
        let _lock = self.lock()?;
        if self.blob_path(blob).exists() {
            return Ok(ChunkAnswer::BlobComplete);
        }
        let dir = self.chunk_dir(blob);
        fs::create_dir_all(&dir).map_err(|e| Error::io(&dir, e))?;
        let p = dir.join(format!("{index:010}"));
        if let Ok(existing) = fs::read(&p) {
            return Ok(ChunkAnswer::AlreadyStored(h2(&existing)));
        }
        write_atomic(&self.root, &p, sealed)?;
        Ok(ChunkAnswer::Stored(h2(sealed)))
    }

    fn complete_blob(&self, blob: &BlobId, chunk_count: u32, hc: &[u8; 128]) -> Result<BlobInfo> {
        let _lock = self.lock()?;
        let final_path = self.blob_path(blob);
        if final_path.exists() {
            let info = blob_info(blob, &final_path)?;
            if info.ciphertext_hash != *hc || info.chunk_count != chunk_count {
                return Err(Error::Vault {
                    status: 422,
                    code: "hash_mismatch".into(),
                    detail: Some("the blob is complete with other bytes".into()),
                });
            }
            return Ok(info);
        }
        let dir = self.chunk_dir(blob);
        let mut all = Vec::new();
        for i in 0..chunk_count {
            let p = dir.join(format!("{i:010}"));
            let c = fs::read(&p).map_err(|_| Error::Vault {
                status: 422,
                code: "chunk_missing".into(),
                detail: Some(format!("chunk {i}")),
            })?;
            if i + 1 < chunk_count && c.len() != CHUNK as usize + CHUNK_OVERHEAD {
                return Err(Error::Vault {
                    status: 422,
                    code: "chunk_size".into(),
                    detail: Some(format!("chunk {i}")),
                });
            }
            all.extend_from_slice(&c);
        }
        if h2(&all) != *hc {
            return Err(Error::Vault {
                status: 422,
                code: "hash_mismatch".into(),
                detail: None,
            });
        }
        let parent = final_path.parent().expect("parent");
        fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
        write_atomic(&self.root, &final_path, &all)?;
        fs::remove_dir_all(&dir).map_err(|e| Error::io(&dir, e))?;
        Ok(BlobInfo {
            id: *blob,
            device: [0; 16],
            size: all.len() as u64,
            ciphertext_hash: *hc,
            chunk_count,
        })
    }

    fn list_blobs(&self, after: &str, limit: u32) -> Result<BlobPage> {
        let mut blobs = Vec::new();
        let mut next = after.to_string();
        'outer: for pre in read_dir_sorted(&self.root.join("blobs"))? {
            for b in read_dir_sorted(&pre)? {
                let name = file_name(&b);
                let Some(hex) = name.strip_suffix(".blob") else {
                    continue;
                };
                let Some(id) = parse_device(hex) else {
                    continue;
                };
                if !after.is_empty() && hex <= after {
                    continue;
                }
                if blobs.len() >= limit as usize {
                    break 'outer;
                }
                blobs.push(blob_info(&id, &b)?);
                next = hex.to_string();
            }
        }
        Ok(BlobPage {
            blobs,
            next_cursor: next,
        })
    }

    fn blob_ids(&self, _page_size: u32) -> Result<BTreeSet<BlobId>> {
        let mut ids = BTreeSet::new();
        for pre in read_dir_sorted(&self.root.join("blobs"))? {
            for b in read_dir_sorted(&pre)? {
                if let Some(id) = file_name(&b).strip_suffix(".blob").and_then(parse_device) {
                    ids.insert(id);
                }
            }
        }
        Ok(ids)
    }

    fn get_blob(&self, blob: &BlobId, offset: u64) -> Result<Option<Box<dyn Read + Send + '_>>> {
        let p = self.blob_path(blob);
        let mut f = match File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::io(&p, e)),
        };
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| Error::io(&p, e))?;
        Ok(Some(Box::new(f)))
    }

    fn tenant_summary(&self) -> Result<TenantSummary> {
        let streams = self
            .devices()?
            .iter()
            .map(|d| self.summary_of(d))
            .collect::<Result<Vec<_>>>()?;
        Ok(TenantSummary {
            has_directory: !self.statement_versions(DIRECTORY, "main")?.is_empty(),
            redactions: self.list_statements(REDACTION)?.len() as u64,
            streams,
            quota: None,
        })
    }

    fn put_blob(&self, info: &BlobInfo, sealed: &mut dyn Read) -> Result<()> {
        let _lock = self.lock()?;
        let final_path = self.blob_path(&info.id);
        if final_path.exists() {
            return Ok(());
        }
        let tmp = self
            .root
            .join("incoming")
            .join(format!("{}.blob", hex_encode(&info.id)));
        let mut f = File::create(&tmp).map_err(|e| Error::io(&tmp, e))?;
        let mut hasher = h2_stream();
        let mut buf = vec![0u8; 1 << 16];
        let mut size = 0u64;
        loop {
            let n = sealed.read(&mut buf).map_err(|e| Error::io(&tmp, e))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            f.write_all(&buf[..n]).map_err(|e| Error::io(&tmp, e))?;
            size += n as u64;
        }
        let hc = hasher.finish();
        if hc != info.ciphertext_hash || size != info.size {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(Error::Protocol(format!(
                "blob {} does not match its listed ciphertext hash",
                hex_encode(&info.id)
            )));
        }
        f.sync_all().map_err(|e| Error::io(&tmp, e))?;
        drop(f);
        let parent = final_path.parent().expect("parent");
        fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
        fs::rename(&tmp, &final_path).map_err(|e| Error::io(&final_path, e))?;
        sync_dir(parent)
    }
}

impl FolderStore {
    fn check_redaction(&self, r: &proto::Redaction) -> Result<()> {
        for t in &r.targets {
            let device: DeviceId =
                t.device.as_ref().try_into().map_err(|_| {
                    Error::Protocol("redaction target device is not 16 bytes".into())
                })?;
            let pos = Position {
                generation: t.r#gen,
                epoch: t.epoch,
                seq: t.seq,
            };
            let path = self.segment_path(&device, pos.generation, pos.epoch);
            let frame = if path.exists() {
                self.counted_frames(&path)?
                    .0
                    .into_iter()
                    .nth(pos.seq as usize)
            } else {
                None
            };
            let ok = match frame {
                Some(Served::Record(rec)) => {
                    Record::parse(&rec)?.header.kind == Kind::Entry
                        && h2(&rec[inkluse_core::record::HEADER_LEN..])[..] == t.body_hash[..]
                }
                Some(Served::Tombstone(ts)) => ts.body_hash()[..] == t.body_hash[..],
                None => false,
            };
            if !ok {
                return Err(Error::Vault {
                    status: 422,
                    code: "redaction_mismatch".into(),
                    detail: Some("a target names no stored entry with that body".into()),
                });
            }
        }
        Ok(())
    }
}

/// The verified head after a segment's counted frames; `None` when empty.
fn head_of(frames: &[Served]) -> Result<Option<Head>> {
    let Some(first) = frames.first() else {
        return Ok(None);
    };
    let Served::Record(open) = first else {
        return Err(Error::Protocol("a segment starts with a tombstone".into()));
    };
    let open_rec = Record::parse(open)?;
    let u_prev = open_rec.open_msg()?.u_prev;
    let mut t = inkluse_core::record::rh(open)?;
    let mut last_rh = t;
    let mut is_final = false;
    let mut wall = 0;
    let mut epoch_bytes = open.len() as u64;
    for f in &frames[1..] {
        last_rh = f.rh()?;
        t = t_next(&t, &last_rh);
        match f {
            Served::Record(r) => {
                epoch_bytes += r.len() as u64;
                let rec = Record::parse(r)?;
                if rec.header.kind.is_checkpoint() {
                    let m = rec.checkpoint_msg()?;
                    is_final = m.is_final;
                    wall = m.wall_time_ms;
                }
            }
            Served::Tombstone(_) => epoch_bytes += inkluse_core::record::TOMBSTONE_LEN as u64,
        }
    }
    let last = frames.last().expect("non-empty").header()?;
    Ok(Some(Head {
        pos: last.position(),
        t,
        u_prev,
        last_rh,
        is_final,
        // The store checks Ed25519 only, so no seal of its counts as full.
        sealed: false,
        wall_time_ms: wall,
        newest_seal_wall_ms: None,
        epoch_bytes,
        signatures: SignatureCheck::Ed25519Only,
    }))
}

fn stored_head(h: &Head) -> StoredHead {
    StoredHead {
        generation: h.pos.generation,
        epoch: h.pos.epoch,
        next_seq: h.pos.seq + 1,
        is_final: h.is_final,
        t: h.t,
    }
}

pub(crate) fn decode_statement(bytes: &[u8]) -> Result<proto::Statement> {
    Ok(inkluse_core::statement::parse_statement(bytes)?)
}

pub(crate) fn decode_redaction(st: &proto::Statement) -> Result<proto::Redaction> {
    Ok(inkluse_core::decode_canonical(
        st.body.as_ref(),
        "redaction body is not canonical protobuf",
    )?)
}

/// Every `(device, position, body hash)` the statements name.
pub(crate) fn redaction_targets(
    statements: &[proto::Statement],
) -> Result<Vec<(DeviceId, Position, [u8; 128])>> {
    let mut out = Vec::new();
    for st in statements {
        for t in decode_redaction(st)?.targets {
            out.push((
                t.device
                    .as_ref()
                    .try_into()
                    .map_err(|_| Error::Format(inkluse_core::Error::Malformed("target device")))?,
                Position {
                    generation: t.r#gen,
                    epoch: t.epoch,
                    seq: t.seq,
                },
                t.body_hash
                    .as_ref()
                    .try_into()
                    .map_err(|_| Error::Format(inkluse_core::Error::Malformed("target hash")))?,
            ));
        }
    }
    Ok(out)
}

fn blob_info(id: &BlobId, path: &Path) -> Result<BlobInfo> {
    let mut f = File::open(path).map_err(|e| Error::io(path, e))?;
    let mut hasher = h2_stream();
    let mut buf = vec![0u8; 1 << 16];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|e| Error::io(path, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    let full = CHUNK + CHUNK_OVERHEAD as u64;
    Ok(BlobInfo {
        id: *id,
        device: [0; 16],
        size,
        ciphertext_hash: hasher.finish(),
        chunk_count: size.div_ceil(full) as u32,
    })
}

/// `device:gen.epoch.seq` per device, comma separated: the last position
/// handed out of each stream.
fn parse_cursor(s: &str) -> Result<BTreeMap<DeviceId, Position>> {
    let mut out = BTreeMap::new();
    if s.is_empty() {
        return Ok(out);
    }
    let bad = || Error::Vault {
        status: 400,
        code: "invalid_request".into(),
        detail: Some("unknown cursor".into()),
    };
    for part in s.split(',') {
        let (dev, pos) = part.split_once(':').ok_or_else(bad)?;
        let device = parse_device(dev).ok_or_else(bad)?;
        let mut it = pos.split('.').map(|n| n.parse::<u32>());
        let (Some(Ok(g)), Some(Ok(e)), Some(Ok(q)), None) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            return Err(bad());
        };
        out.insert(
            device,
            Position {
                generation: g,
                epoch: e,
                seq: q,
            },
        );
    }
    Ok(out)
}

fn format_cursor(c: &BTreeMap<DeviceId, Position>) -> String {
    c.iter()
        .map(|(d, p)| format!("{}:{}.{}.{}", hex_encode(d), p.generation, p.epoch, p.seq))
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_device(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    hex_decode(s).ok()?.try_into().ok()
}

fn parse_padded(name: &str, suffix: &str, width: usize) -> Option<u32> {
    let digits = name.strip_suffix(suffix)?;
    if digits.len() != width || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn read_dir_sorted(dir: &Path) -> Result<Vec<PathBuf>> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::io(dir, e)),
    };
    let mut out = rd
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| Error::io(dir, e))?;
    out.sort();
    Ok(out)
}

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| Error::io(dir, e))
}

/// Writes under `incoming/`, syncs, and renames over `path`.
pub(crate) fn write_atomic(root: &Path, path: &Path, bytes: &[u8]) -> Result<()> {
    let incoming = root.join("incoming");
    fs::create_dir_all(&incoming).map_err(|e| Error::io(&incoming, e))?;
    let tmp = incoming.join(format!(
        "{}.{}.tmp",
        file_name(path),
        hex_encode(&inkluse_core::primitives::os_random::<8>())
    ));
    let mut f = File::create(&tmp).map_err(|e| Error::io(&tmp, e))?;
    f.write_all(bytes).map_err(|e| Error::io(&tmp, e))?;
    f.sync_all().map_err(|e| Error::io(&tmp, e))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|e| Error::io(path, e))?;
    sync_dir(path.parent().expect("a file has a parent"))
}

/// Like [`write_atomic`], but never replaces an existing file.
fn write_new(root: &Path, path: &Path, bytes: &[u8]) -> Result<()> {
    if path.exists() {
        return Err(Error::Vault {
            status: 409,
            code: "version_conflict".into(),
            detail: Some("the statement version exists".into()),
        });
    }
    write_atomic(root, path, bytes)
}
