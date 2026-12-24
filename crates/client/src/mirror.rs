//! Mirroring every sealed object from one store into another (spec §10.4,
//! folder-vault.md): vault to folder, folder to vault, folder to
//! folder. Keyless. A mirror never deletes what the source stopped listing,
//! never applies a purge (purge statements are not copied), and applies
//! redactions only through [`apply_redactions`].

use std::collections::BTreeMap;
use std::io::{Seek, SeekFrom};

use inkluse_core::keys::DeviceId;
use inkluse_core::statement::{DIRECTORY, REDACTION, redaction_number, verify_statement};
use inkluse_core::text::hex_encode;
use serde::Serialize;

use crate::directory::{current_version, fetch_versions};
use crate::error::{Error, Result};
use crate::store::folder::{FolderStore, decode_statement};
use crate::store::http::HttpStore;
use crate::store::{BatchAnswer, Served, Store, split_at_checkpoints};

pub struct MirrorOptions {
    /// Where the last run stopped: the source's record and blob cursors.
    pub records_after: String,
    pub blobs_after: String,
    pub page_size: u32,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct MirrorReport {
    pub statements: usize,
    pub batches: usize,
    pub records: usize,
    /// Records the destination left out: a revoked device's after its seal.
    pub left_out: usize,
    pub blobs: usize,
    /// Positions where the destination holds other bytes than the source:
    /// one of the two histories is forked.
    pub conflicts: Vec<String>,
    /// Records the source served that no checkpoint closed.
    pub unclosed: usize,
    /// Cursors to pass next time.
    pub records_after: String,
    pub blobs_after: String,
}

/// Copies statements, records and blobs the destination does not hold.
pub fn mirror(src: &dyn Store, dst: &dyn Store, opts: &MirrorOptions) -> Result<MirrorReport> {
    if src.owner_anchor() != dst.owner_anchor() {
        return Err(Error::Protocol(
            "source and destination are different tenants".into(),
        ));
    }
    let mut report = MirrorReport {
        records_after: opts.records_after.clone(),
        blobs_after: opts.blobs_after.clone(),
        ..MirrorReport::default()
    };
    copy_statements(src, dst, &mut report)?;

    // Blobs before records, so no copied entry names a missing blob.
    let mut after = opts.blobs_after.clone();
    loop {
        let page = src.list_blobs(&after, opts.page_size)?;
        if page.blobs.is_empty() {
            break;
        }
        for b in &page.blobs {
            if dst.get_blob(&b.id, 0)?.is_some() {
                continue;
            }
            let Some(mut reader) = src.get_blob(&b.id, 0)? else {
                continue;
            };
            dst.put_blob(b, &mut reader)?;
            report.blobs += 1;
        }
        if page.next_cursor == after {
            break;
        }
        after = page.next_cursor;
        report.blobs_after = after.clone();
    }

    let mut carry: BTreeMap<DeviceId, Vec<Served>> = BTreeMap::new();
    let mut after = opts.records_after.clone();
    loop {
        let page = src.list_records(&after, opts.page_size)?;
        if page.records.is_empty() {
            break;
        }
        for s in page.records {
            carry.entry(s.header()?.device).or_default().push(s);
        }
        for (device, items) in std::mem::take(&mut carry) {
            let (batches, rest) =
                split_at_checkpoints(items, |s| s.header().is_ok_and(|h| h.kind.is_checkpoint()));
            for b in batches {
                let last = b.last().expect("non-empty").header()?.position();
                match dst.append_served(&device, &b)? {
                    BatchAnswer::Stored(head) => {
                        report.batches += 1;
                        report.records += b.len();
                        if head
                            .and_then(|h| h.last_position())
                            .is_none_or(|p| p < last)
                        {
                            report.left_out += b.len();
                        }
                    }
                    BatchAnswer::Refused(_) => report.conflicts.push(format!(
                        "device {} at {:?}",
                        hex_encode(&device),
                        b[0].header()?.position()
                    )),
                }
            }
            if !rest.is_empty() {
                carry.insert(device, rest);
            }
        }
        if page.next_cursor == after {
            break;
        }
        after = page.next_cursor;
        if carry.is_empty() {
            report.records_after = after.clone();
        }
    }
    report.unclosed = carry.values().map(Vec::len).sum();
    Ok(report)
}

fn copy_statements(src: &dyn Store, dst: &dyn Store, report: &mut MirrorReport) -> Result<()> {
    let have = current_version(dst)?.unwrap_or(0);
    let latest = current_version(src)?.unwrap_or(0);
    for v in have + 1..=latest {
        let bytes = src
            .get_statement(DIRECTORY, "main", Some(v))?
            .ok_or_else(|| Error::Protocol(format!("directory version {v} is not served")))?;
        dst.put_statement(&bytes)?;
        report.statements += 1;
    }
    let mut numbers: Vec<u64> = src
        .list_statements(REDACTION)?
        .iter()
        .filter_map(|s| redaction_number(&s.name))
        .collect();
    numbers.sort_unstable();
    let held: Vec<u64> = dst
        .list_statements(REDACTION)?
        .iter()
        .filter_map(|s| redaction_number(&s.name))
        .collect();
    for n in numbers.into_iter().filter(|n| !held.contains(n)) {
        let bytes = src
            .get_statement(REDACTION, &n.to_string(), Some(1))?
            .ok_or_else(|| Error::Protocol(format!("redaction {n} is listed but not served")))?;
        dst.put_statement(&bytes)?;
        report.statements += 1;
    }
    Ok(())
}

/// `mirror --apply-redactions`: verifies the folder's directory chain and
/// every redaction statement with all three owner signatures against the
/// anchor, then applies them all. Nothing is changed if any fails.
pub fn apply_redactions(dst: &FolderStore) -> Result<(usize, usize)> {
    let oa = *dst.owner_anchor();
    let latest = current_version(dst)?
        .ok_or_else(|| Error::Alarm("the folder holds no directory".into()))?;
    let chain = fetch_versions(dst, &oa, None, 0, latest)?;
    let owner = chain.last().expect("latest ≥ 1").0.owner;
    for s in dst.list_statements(REDACTION)? {
        let bytes = dst
            .get_statement(REDACTION, &s.name, Some(1))?
            .ok_or_else(|| Error::Protocol(format!("redaction {} vanished", s.name)))?;
        verify_statement(
            &decode_statement(&bytes)?,
            &owner,
            &inkluse_core::keys::tenant_id(&oa),
            false,
        )
        .map_err(|e| Error::Alarm(format!("redaction {} does not verify: {e}", s.name)))?;
    }
    dst.apply_redactions()
}

/// Moves a folder into an empty tenant of a vault in one request (operation
/// importTenant): the folder's layout as a tar, built under its `incoming/`.
pub fn upload_archive(src: &FolderStore, vault: &HttpStore) -> Result<()> {
    let path = src.root().join("incoming").join(format!(
        "upload-{}.tar",
        hex_encode(&inkluse_core::primitives::os_random::<8>())
    ));
    let result = (|| {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| Error::io(&path, e))?;
        let mut tar = tar::Builder::new(file);
        tar.follow_symlinks(false);
        for part in ["inkluse-store.json", "statements", "streams", "blobs"] {
            let p = src.root().join(part);
            if !p.exists() {
                continue;
            }
            if p.is_dir() {
                tar.append_dir_all(part, &p)
            } else {
                tar.append_path_with_name(&p, part)
            }
            .map_err(|e| Error::io(&p, e))?;
        }
        let mut file = tar.into_inner().map_err(|e| Error::io(&path, e))?;
        file.sync_all().map_err(|e| Error::io(&path, e))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| Error::io(&path, e))?;
        vault.import_archive(&file)
    })();
    let _ = std::fs::remove_file(&path);
    result
}
