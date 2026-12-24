//! Reading and checking blobs (spec §7.3): readers check each chunk as they
//! read it and `h` after a full read; anyone holding `hc` checks a stored
//! copy without decrypting.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use inkluse_core::blob::{BlobRef, CHUNK_OVERHEAD, chunk_len, open_chunk};
use serde::Serialize;

use crate::error::{Error, Result};
use crate::rules::h2_stream;
use crate::store::{BlobId, BlobInfo, Store};

/// Writes the plaintext of the blob `r` names to `out`, chunk by chunk.
/// `out` receives bytes before `h` is checked at the end: on an error, the
/// caller discards what was written.
pub fn read_blob(store: &dyn Store, r: &BlobRef, out: &mut dyn Write) -> Result<()> {
    let mut src = store
        .get_blob(r.id(), 0)?
        .ok_or_else(|| Error::Protocol("the store holds no blob with this id".into()))?;
    let mut h = h2_stream();
    let mut hc = h2_stream();
    let mut written = 0u64;
    for i in 0..r.chunk_count() {
        let len = chunk_len(r.size(), i)? + CHUNK_OVERHEAD;
        let mut sealed = vec![0u8; len];
        src.read_exact(&mut sealed)
            .map_err(|e| Error::io("blob", e))?;
        hc.update(&sealed);
        let plain = open_chunk(
            r.secret(),
            r.id(),
            r.plaintext_hash(),
            i,
            r.chunk_count(),
            &sealed,
        )?;
        let keep = (r.size() - written).min(plain.len() as u64) as usize;
        if plain[keep..].iter().any(|&b| b != 0) {
            return Err(inkluse_core::Error::Malformed("non-zero blob padding").into());
        }
        h.update(&plain[..keep]);
        out.write_all(&plain[..keep])
            .map_err(|e| Error::io("blob output", e))?;
        written += keep as u64;
    }
    let mut extra = [0u8; 1];
    if src.read(&mut extra).map_err(|e| Error::io("blob", e))? != 0 {
        return Err(Error::Protocol(
            "the stored blob is longer than its reference".into(),
        ));
    }
    if hc.finish() != *r.ciphertext_hash() {
        return Err(inkluse_core::Error::Rule("blob does not match its ciphertext hash").into());
    }
    if h.finish() != *r.plaintext_hash() {
        return Err(inkluse_core::Error::Rule("blob does not match its plaintext hash").into());
    }
    Ok(())
}

/// Fetches a stored blob and checks it against `hc` and its sealed length,
/// keyless. `Ok(false)` when it is missing.
pub fn check_stored(
    store: &dyn Store,
    id: &BlobId,
    hc: &[u8; 128],
    sealed_len: u64,
) -> Result<bool> {
    let Some(mut src) = store.get_blob(id, 0)? else {
        return Ok(false);
    };
    let mut h = h2_stream();
    let mut buf = vec![0u8; 1 << 16];
    let mut n_total = 0u64;
    loop {
        let n = src.read(&mut buf).map_err(|e| Error::io("blob", e))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        n_total += n as u64;
    }
    if n_total != sealed_len || h.finish() != *hc {
        return Err(Error::Protocol(format!(
            "blob {} does not match its ciphertext hash",
            inkluse_core::text::hex_encode(id)
        )));
    }
    Ok(true)
}

/// What `verify --blobs` found.
#[derive(Clone, Debug, Default, Serialize)]
pub struct BlobCheck {
    pub referenced: usize,
    /// Not in the store's index.
    pub missing: Vec<String>,
    /// Listed with another size or hash than the entry names.
    pub mismatched: Vec<String>,
    /// Fetched and hashed: matched, or failed.
    pub fetched_ok: usize,
    pub fetched_bad: Vec<String>,
    /// In the index but named by no reference given (`--orphans`).
    pub orphans: Vec<String>,
}

/// Checks the blobs a replica references against the store's index, and
/// fetches every `sample`-th one (`1` for all, `0` for none) to hash it.
pub fn verify_blobs(
    store: &dyn Store,
    referenced: &[(BlobId, [u8; 128], u64)],
    sample: usize,
    page_size: u32,
) -> Result<BlobCheck> {
    let mut index: BTreeMap<BlobId, BlobInfo> = BTreeMap::new();
    let mut after = String::new();
    loop {
        let page = store.list_blobs(&after, page_size)?;
        if page.blobs.is_empty() {
            break;
        }
        for b in page.blobs {
            index.insert(b.id, b);
        }
        if page.next_cursor == after {
            break;
        }
        after = page.next_cursor;
    }
    let hex = inkluse_core::text::hex_encode;
    let mut out = BlobCheck {
        referenced: referenced.len(),
        ..BlobCheck::default()
    };
    for (i, (id, hc, len)) in referenced.iter().enumerate() {
        match index.remove(id) {
            None => out.missing.push(hex(id)),
            Some(b) if b.ciphertext_hash != *hc || b.size != *len => out.mismatched.push(hex(id)),
            Some(_) => {
                if sample > 0 && i % sample == 0 {
                    match check_stored(store, id, hc, *len) {
                        Ok(true) => out.fetched_ok += 1,
                        _ => out.fetched_bad.push(hex(id)),
                    }
                }
            }
        }
    }
    out.orphans = index.keys().map(|id| hex(id)).collect();
    Ok(out)
}
