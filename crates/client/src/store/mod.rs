//! The storage a tenant lives in: the vault's HTTP API ([`http::HttpStore`])
//! or a plain folder ([`folder::FolderStore`], spec/api/folder-vault.md).
//!
//! Everything a store answers is unverified. Writers judge its heads with
//! the outbox history, readers judge its records with the stream rules.

pub mod folder;
pub mod http;
pub(crate) mod segment;

use std::collections::BTreeSet;
use std::io::Read;

use inkluse_core::blob::{CHUNK, CHUNK_OVERHEAD};
use inkluse_core::keys::{DeviceId, OwnerAnchor};
use inkluse_core::record::{Header, Position, Tombstone};
use inkluse_core::writer::HistoryPoint;

use crate::error::{Error, Result};

pub type BlobId = [u8; 16];

/// Where a device's stored stream ends, as the store reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredHead {
    pub generation: u32,
    pub epoch: u32,
    /// Count of records stored in that epoch.
    pub next_seq: u32,
    pub is_final: bool,
    /// `t` through `next_seq − 1`.
    pub t: [u8; 128],
}

impl StoredHead {
    /// The head as a point of a writer's history: its last record's position
    /// and `t` through it.
    pub fn point(&self) -> Option<HistoryPoint> {
        let seq = self.next_seq.checked_sub(1)?;
        Some(HistoryPoint {
            pos: Position {
                generation: self.generation,
                epoch: self.epoch,
                seq,
            },
            t: self.t,
        })
    }

    pub fn last_position(&self) -> Option<Position> {
        self.point().map(|p| p.pos)
    }
}

/// The answer to a batch: both carry the stored head (`None`: nothing stored).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchAnswer {
    /// The batch is stored, or was stored already.
    Stored(Option<StoredHead>),
    /// The batch does not continue the stored stream; nothing was stored.
    Refused(Option<StoredHead>),
}

/// A record as a store serves it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Served {
    Record(Vec<u8>),
    Tombstone(Tombstone),
}

impl Served {
    pub fn header(&self) -> Result<Header> {
        Ok(match self {
            Served::Record(r) => Header::parse(r)?,
            Served::Tombstone(t) => t.parsed_header(),
        })
    }

    pub fn rh(&self) -> Result<[u8; 128]> {
        Ok(match self {
            Served::Record(r) => inkluse_core::record::rh(r)?,
            Served::Tombstone(t) => t.rh(),
        })
    }

    pub fn as_stored(&self) -> inkluse_core::stream::Stored<'_> {
        match self {
            Served::Record(r) => inkluse_core::stream::Stored::Record(r),
            Served::Tombstone(t) => inkluse_core::stream::Stored::Tombstone(t),
        }
    }
}

/// One page of the tenant's records after a cursor.
#[derive(Clone, Debug, Default)]
pub struct RecordPage {
    pub records: Vec<Served>,
    /// Pass as `after` to continue; unchanged when nothing is new.
    pub next_cursor: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementRef {
    pub class: String,
    pub name: String,
    pub version: u64,
}

/// A complete blob as the store lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobInfo {
    pub id: BlobId,
    /// The device whose writer uploaded it; zero where the store does not know.
    pub device: DeviceId,
    /// Sealed size in bytes.
    pub size: u64,
    pub ciphertext_hash: [u8; 128],
    pub chunk_count: u32,
}

#[derive(Clone, Debug, Default)]
pub struct BlobPage {
    pub blobs: Vec<BlobInfo>,
    pub next_cursor: String,
}

/// The answer to one chunk upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkAnswer {
    /// Stored now; the store's `H2` of what it holds.
    Stored([u8; 128]),
    /// A chunk was stored already and nothing changed; `H2` of what it holds.
    AlreadyStored([u8; 128]),
    /// The blob is complete; no chunk is accepted.
    BlobComplete,
}

/// One stream of the tenant summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamSummary {
    pub device: DeviceId,
    pub head: Option<StoredHead>,
    /// The newest mark and seal records, exactly as stored.
    pub newest_mark: Option<Vec<u8>>,
    pub newest_seal: Option<Vec<u8>>,
    /// The open record of the stream's newest epoch, exactly as stored.
    pub newest_open: Option<Vec<u8>>,
}

/// What a keyless status check needs besides statements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantSummary {
    pub has_directory: bool,
    pub redactions: u64,
    pub streams: Vec<StreamSummary>,
    /// What the tenant stores against its quota; none for a store without
    /// one (a folder vault).
    pub quota: Option<Quota>,
}

/// A tenant's stored bytes and its quota, as the vault counts them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quota {
    pub used_bytes: u64,
    pub quota_bytes: u64,
}

/// One tenant's storage. Object safe: callers hold a `&dyn Store`.
pub trait Store: Send + Sync {
    /// The tenant's owner anchor, which names it.
    fn owner_anchor(&self) -> &OwnerAnchor;

    /// Where the store is (base URL or folder); a record cursor is valid
    /// only for the store that handed it out.
    fn location(&self) -> String;

    /// The current version of every statement of `class`.
    fn list_statements(&self, class: &str) -> Result<Vec<StatementRef>>;

    /// A statement's bytes (an encoded `Statement`), exactly as stored; the
    /// current version when `version` is `None`.
    fn get_statement(
        &self,
        class: &str,
        name: &str,
        version: Option<u64>,
    ) -> Result<Option<Vec<u8>>>;

    /// Stores the next version of a statement (an encoded `Statement`).
    fn put_statement(&self, statement: &[u8]) -> Result<()>;

    /// Appends one batch of a device's records, atomically.
    fn append_batch(&self, device: &DeviceId, records: &[Vec<u8>]) -> Result<BatchAnswer>;

    fn stream_head(&self, device: &DeviceId) -> Result<Option<StoredHead>>;

    /// Records after `after` (empty for the start), in the store's order.
    fn list_records(&self, after: &str, limit: u32) -> Result<RecordPage>;

    /// [`Store::list_records`] without the records of `not_device`: what a
    /// writer reads of the other devices without downloading its own uploads.
    /// A page may come back emptier than `limit`; its cursor still moves.
    fn list_records_except(
        &self,
        after: &str,
        limit: u32,
        not_device: &DeviceId,
    ) -> Result<RecordPage> {
        let mut page = self.list_records(after, limit)?;
        page.records
            .retain(|r| r.header().is_ok_and(|h| h.device != *not_device));
        Ok(page)
    }

    /// Uploads sealed chunk `index` of a blob of `device`'s writer.
    fn put_chunk(
        &self,
        device: &DeviceId,
        blob: &BlobId,
        index: u32,
        sealed: &[u8],
    ) -> Result<ChunkAnswer>;

    /// Closes an upload; the store hashes what it holds and compares.
    fn complete_blob(&self, blob: &BlobId, chunk_count: u32, hc: &[u8; 128]) -> Result<BlobInfo>;

    fn list_blobs(&self, after: &str, limit: u32) -> Result<BlobPage>;

    /// The id of every complete blob, `page_size` per request: what the
    /// keyless status check remembers. A store that can list ids without
    /// reading the blobs does so.
    fn blob_ids(&self, page_size: u32) -> Result<BTreeSet<BlobId>> {
        let mut ids = BTreeSet::new();
        let mut after = String::new();
        loop {
            let page = self.list_blobs(&after, page_size)?;
            if page.blobs.is_empty() {
                break;
            }
            ids.extend(page.blobs.iter().map(|b| b.id));
            if page.next_cursor == after {
                break;
            }
            after = page.next_cursor;
        }
        Ok(ids)
    }

    /// A complete blob's sealed bytes from `offset`; `None` if there is none.
    fn get_blob(&self, blob: &BlobId, offset: u64) -> Result<Option<Box<dyn Read + Send + '_>>>;

    fn tenant_summary(&self) -> Result<TenantSummary>;

    /// Appends a batch as another store served it, tombstones included. A
    /// store that receives no tombstones (the vault) takes records only.
    fn append_served(&self, device: &DeviceId, batch: &[Served]) -> Result<BatchAnswer> {
        let records = batch
            .iter()
            .map(|s| match s {
                Served::Record(r) => Ok(r.clone()),
                Served::Tombstone(_) => Err(Error::Unsupported(
                    "this store takes no tombstones in a batch; a redacted stream moves by \
                     archive import into an empty tenant"
                        .into(),
                )),
            })
            .collect::<Result<Vec<_>>>()?;
        self.append_batch(device, &records)
    }

    /// Stores a complete sealed blob read from `sealed`, chunk by chunk.
    fn put_blob(&self, info: &BlobInfo, sealed: &mut dyn Read) -> Result<()> {
        let full = CHUNK as usize + CHUNK_OVERHEAD;
        let mut left = info.size;
        for i in 0..info.chunk_count {
            let len = if i + 1 == info.chunk_count {
                left
            } else {
                full as u64
            };
            if len > left || len == 0 || len > full as u64 {
                return Err(Error::Protocol(
                    "blob size does not fit its chunk count".into(),
                ));
            }
            let mut buf = vec![0u8; len as usize];
            sealed
                .read_exact(&mut buf)
                .map_err(|e| Error::io("blob source", e))?;
            left -= len;
            match self.put_chunk(&info.device, &info.id, i, &buf)? {
                ChunkAnswer::Stored(h) | ChunkAnswer::AlreadyStored(h)
                    if h == inkluse_core::h2(&buf) => {}
                ChunkAnswer::Stored(_) | ChunkAnswer::AlreadyStored(_) => {
                    return Err(Error::Protocol(format!(
                        "blob {}: chunk {i} is stored with other bytes",
                        inkluse_core::text::hex_encode(&info.id)
                    )));
                }
                ChunkAnswer::BlobComplete => return Ok(()),
            }
        }
        self.complete_blob(&info.id, info.chunk_count, &info.ciphertext_hash)?;
        Ok(())
    }
}

/// Splits one device's records, in stream order, into the runs that end at
/// each checkpoint; the records after the last checkpoint come back apart.
pub(crate) fn split_at_checkpoints<T>(
    items: Vec<T>,
    is_checkpoint: impl Fn(&T) -> bool,
) -> (Vec<Vec<T>>, Vec<T>) {
    let mut batches = Vec::new();
    let mut run = Vec::new();
    for item in items {
        let end = is_checkpoint(&item);
        run.push(item);
        if end {
            batches.push(std::mem::take(&mut run));
        }
    }
    (batches, run)
}
