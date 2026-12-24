//! Blobs: an attachment's file in sealed chunks (spec/format.md §7).
//!
//! The writer computes `h` over the file first, then seals chunk by chunk with
//! [`seal_chunk`], and completes the blob only if its sealing pass recomputes
//! the same `h` (that file handling is the caller's). [`seal_blob`] does both
//! passes over a file in memory.

use crate::pad::padded_len;
use crate::primitives::{Key, Label, LayerKeys, kdf2, open_layers, os_random, seal_layers};
use crate::proto;
use crate::record::hash128;
use crate::{Error, h2};

pub const CHUNK: u64 = 1 << 20;
pub const MAX_CHUNKS: u64 = 1 << 20;
/// The largest file a blob holds, `2^40` bytes: `2^20` chunks of `2^20`.
pub const MAX_SIZE: u64 = CHUNK * MAX_CHUNKS;
/// Bytes each sealed chunk adds: two tags.
pub const CHUNK_OVERHEAD: usize = 32;

/// `N = ceil(padded_len(S) / 2^20)`, at most `2^20`. `S` is checked against
/// [`MAX_SIZE`] before it is padded.
pub fn chunk_count(size: u64) -> Result<u32, Error> {
    if size > MAX_SIZE {
        return Err(Error::Malformed("blob above 2^40 bytes"));
    }
    let n = padded_len(size).div_ceil(CHUNK);
    if n > MAX_CHUNKS {
        return Err(Error::Malformed("blob above 2^20 chunks"));
    }
    Ok(n as u32)
}

/// The plaintext length of chunk `i`, padding included.
pub fn chunk_len(size: u64, i: u32) -> Result<usize, Error> {
    let n = chunk_count(size)?;
    if i >= n {
        return Err(Error::Malformed("chunk index beyond the blob"));
    }
    let t = padded_len(size);
    let start = u64::from(i) * CHUNK;
    Ok((t - start).min(CHUNK) as usize)
}

fn chunk_keys(bs: &Key, id: &[u8; 16], h: &[u8; 128], i: u32, n: u32) -> LayerKeys {
    let fin = u8::from(i + 1 == n);
    LayerKeys::from_derived(kdf2(
        bs,
        h,
        &Label::new("chunk").field(id).u32(i).u32(n).u8(fin),
        88,
    ))
}

fn chunk_aad(id: &[u8; 16], i: u32, n: u32) -> Label {
    let fin = u8::from(i + 1 == n);
    Label::new("chunk-aad").field(id).u32(i).u32(n).u8(fin)
}

/// Seals chunk `i` of `n`; `chunk` is the plaintext of that chunk, the zero
/// padding of the last one included.
pub fn seal_chunk(
    bs: &Key,
    id: &[u8; 16],
    h: &[u8; 128],
    i: u32,
    n: u32,
    chunk: &[u8],
) -> Result<Vec<u8>, Error> {
    if i >= n || chunk.is_empty() || chunk.len() as u64 > CHUNK {
        return Err(Error::Malformed("chunk index or length"));
    }
    let aad = chunk_aad(id, i, n);
    Ok(seal_layers(
        &chunk_keys(bs, id, h, i, n),
        aad.as_bytes(),
        chunk,
    ))
}

/// Opens chunk `i` of `n`.
pub fn open_chunk(
    bs: &Key,
    id: &[u8; 16],
    h: &[u8; 128],
    i: u32,
    n: u32,
    sealed: &[u8],
) -> Result<Vec<u8>, Error> {
    if i >= n {
        return Err(Error::Malformed("chunk index beyond the blob"));
    }
    let aad = chunk_aad(id, i, n);
    open_layers(&chunk_keys(bs, id, h, i, n), aad.as_bytes(), sealed)
}

/// The reference an entry carries for a blob. Built only through
/// [`BlobRef::new`] and [`BlobRef::from_proto`], so its size is within
/// [`MAX_SIZE`] and its chunk count follows from it.
#[derive(Clone, PartialEq, Eq)]
pub struct BlobRef {
    id: [u8; 16],
    secret: Key,
    plaintext_hash: [u8; 128],
    ciphertext_hash: [u8; 128],
    size: u64,
    chunk_count: u32,
}

impl std::fmt::Debug for BlobRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobRef")
            .field("size", &self.size)
            .field("chunk_count", &self.chunk_count)
            .finish_non_exhaustive()
    }
}

impl BlobRef {
    /// A reference from its parts; refuses a size above [`MAX_SIZE`] and a
    /// chunk count that does not follow from the size.
    pub fn new(
        id: [u8; 16],
        secret: Key,
        plaintext_hash: [u8; 128],
        ciphertext_hash: [u8; 128],
        size: u64,
        chunk_count: u32,
    ) -> Result<Self, Error> {
        if self::chunk_count(size)? != chunk_count {
            return Err(Error::Malformed(
                "chunk count does not follow from the size",
            ));
        }
        Ok(BlobRef {
            id,
            secret,
            plaintext_hash,
            ciphertext_hash,
            size,
            chunk_count,
        })
    }

    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }

    pub fn secret(&self) -> &Key {
        &self.secret
    }

    pub fn plaintext_hash(&self) -> &[u8; 128] {
        &self.plaintext_hash
    }

    pub fn ciphertext_hash(&self) -> &[u8; 128] {
        &self.ciphertext_hash
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn chunk_count(&self) -> u32 {
        self.chunk_count
    }

    pub fn to_proto(&self) -> proto::BlobRef {
        proto::BlobRef {
            id: self.id.to_vec().into(),
            secret: self.secret.as_bytes().to_vec().into(),
            plaintext_hash: self.plaintext_hash.to_vec().into(),
            ciphertext_hash: self.ciphertext_hash.to_vec().into(),
            size: self.size,
            chunk_count: self.chunk_count,
        }
    }

    /// Checks lengths and that `chunk_count` follows from `size`.
    pub fn from_proto(p: &proto::BlobRef) -> Result<Self, Error> {
        BlobRef::new(
            p.id.as_ref()
                .try_into()
                .map_err(|_| Error::Malformed("blob id is not 16 bytes"))?,
            Key::from_bytes(
                p.secret
                    .as_ref()
                    .try_into()
                    .map_err(|_| Error::Malformed("blob secret is not 64 bytes"))?,
            ),
            hash128(&p.plaintext_hash, "blob h is not 128 bytes")?,
            hash128(&p.ciphertext_hash, "blob hc is not 128 bytes")?,
            p.size,
            p.chunk_count,
        )
    }

    /// The length of the whole sealed blob.
    pub fn sealed_len(&self) -> u64 {
        padded_len(self.size) + u64::from(self.chunk_count) * CHUNK_OVERHEAD as u64
    }
}

/// Seals a file held in memory with a fresh `BS` and id.
pub fn seal_blob(file: &[u8]) -> Result<(BlobRef, Vec<u8>), Error> {
    seal_blob_with(Key::from_bytes(os_random()), os_random(), file)
}

/// [`seal_blob`] with explicit `BS` and id, for test vectors.
pub fn seal_blob_with(bs: Key, id: [u8; 16], file: &[u8]) -> Result<(BlobRef, Vec<u8>), Error> {
    let size = file.len() as u64;
    let n = chunk_count(size)?;
    let h = h2(file);
    let mut m = file.to_vec();
    m.resize(padded_len(size) as usize, 0);
    let mut blob = Vec::with_capacity(m.len() + n as usize * CHUNK_OVERHEAD);
    for (i, chunk) in m.chunks(CHUNK as usize).enumerate() {
        blob.extend_from_slice(&seal_chunk(&bs, &id, &h, i as u32, n, chunk)?);
    }
    let r = BlobRef {
        id,
        secret: bs,
        plaintext_hash: h,
        ciphertext_hash: h2(&blob),
        size,
        chunk_count: n,
    };
    Ok((r, blob))
}

/// Opens a whole blob: checks `hc`, every chunk, the zero padding and `h`.
pub fn open_blob(r: &BlobRef, blob: &[u8]) -> Result<Vec<u8>, Error> {
    if blob.len() as u64 != r.sealed_len() {
        return Err(Error::Malformed(
            "blob length does not follow from its size",
        ));
    }
    if h2(blob) != r.ciphertext_hash {
        return Err(Error::Rule("blob does not match its ciphertext hash"));
    }
    let mut m = Vec::with_capacity(padded_len(r.size) as usize);
    let mut offset = 0usize;
    for i in 0..r.chunk_count {
        let len = chunk_len(r.size, i)? + CHUNK_OVERHEAD;
        m.extend_from_slice(&open_chunk(
            &r.secret,
            &r.id,
            &r.plaintext_hash,
            i,
            r.chunk_count,
            &blob[offset..offset + len],
        )?);
        offset += len;
    }
    let size = r.size as usize;
    if m[size..].iter().any(|&b| b != 0) {
        return Err(Error::Malformed("non-zero blob padding"));
    }
    m.truncate(size);
    if h2(&m) != r.plaintext_hash {
        return Err(Error::Rule("blob does not match its plaintext hash"));
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(chunk_count(0).unwrap(), 1);
        assert_eq!(chunk_len(0, 0).unwrap(), 256);
        assert_eq!(chunk_count(CHUNK).unwrap(), 1);
        assert_eq!(chunk_count(CHUNK + 1).unwrap(), 2);
        assert_eq!(chunk_len(CHUNK + 1, 1).unwrap(), 32768);
        assert!(chunk_count(1 << 40).is_ok());
        assert!(chunk_count((1 << 40) + 1).is_err());
    }

    #[test]
    fn round_trip_and_flips() {
        let file = b"attachment bytes".repeat(40);
        let (r, blob) = seal_blob(&file).unwrap();
        assert_eq!(open_blob(&r, &blob).unwrap(), file);
        for i in (0..blob.len()).step_by(7) {
            let mut bad = blob.clone();
            bad[i] ^= 1;
            assert!(open_blob(&r, &bad).is_err());
            // Without the hc check, the chunk layer itself refuses.
            let mut r2 = r.clone();
            r2.ciphertext_hash = h2(&bad);
            assert!(open_blob(&r2, &bad).is_err(), "byte {i}");
        }
    }

    #[test]
    fn changed_file_under_the_same_secret_gets_other_keys() {
        let bs = Key::from_bytes([4; 64]);
        let (_, a) = seal_blob_with(bs.clone(), [1; 16], b"version one").unwrap();
        let (_, b) = seal_blob_with(bs, [1; 16], b"version two").unwrap();
        // Same length, same position, same BS: different h, so no shared
        // keystream (XOR of ciphertexts is not the XOR of plaintexts).
        let x: Vec<u8> = a.iter().zip(&b).map(|(p, q)| p ^ q).collect();
        let mut want = [0u8; 11];
        for (i, (p, q)) in b"version one".iter().zip(b"version two").enumerate() {
            want[i] = p ^ q;
        }
        assert_ne!(&x[..11], &want[..]);
    }

    #[test]
    fn a_huge_size_is_refused_before_padding() {
        let (r, _) = seal_blob(b"x").unwrap();
        for size in [u64::MAX, u64::MAX - (1 << 50), MAX_SIZE + 1] {
            assert!(chunk_count(size).is_err(), "{size}");
            let p = proto::BlobRef {
                size,
                chunk_count: 0,
                ..r.to_proto()
            };
            assert!(BlobRef::from_proto(&p).is_err(), "{size}");
        }
    }

    #[test]
    fn one_file_under_one_secret_with_two_ids_meets_no_key_twice() {
        let bs = Key::from_bytes([4; 64]);
        let file = b"the same attachment, sealed twice".repeat(20);
        let (_, a) = seal_blob_with(bs.clone(), [1; 16], &file).unwrap();
        let (_, b) = seal_blob_with(bs, [2; 16], &file).unwrap();
        // Under one key and nonce the two ciphertexts would agree everywhere
        // but in their tags.
        let body = a.len() - CHUNK_OVERHEAD;
        let same = a[..body]
            .iter()
            .zip(&b[..body])
            .filter(|(p, q)| p == q)
            .count();
        assert!(same < body / 16, "{same} of {body} bytes agree");
    }

    #[test]
    fn one_weakened_layer_still_protects_chunks() {
        use crate::primitives::weaken::{self, Weaken};
        let file = b"a long recognisable attachment that must not show up".repeat(8);
        for w in [
            Weaken {
                chacha_identity: true,
                ..Default::default()
            },
            Weaken {
                aes_identity: true,
                ..Default::default()
            },
            Weaken {
                hmac_sha512_constant: true,
                ..Default::default()
            },
            Weaken {
                hmac_sha3_512_constant: true,
                ..Default::default()
            },
        ] {
            weaken::with(w, || {
                let (r, blob) = seal_blob_with(Key::from_bytes([5; 64]), [1; 16], &file).unwrap();
                assert!(
                    !blob.windows(16).any(|b| file.windows(16).any(|p| p == b)),
                    "file visible with one primitive weakened"
                );
                assert_eq!(open_blob(&r, &blob).unwrap(), file);
                let (r2, blob2) = seal_blob_with(Key::from_bytes([6; 64]), [1; 16], &file).unwrap();
                assert_ne!(blob, blob2, "chunk keys still depend on the secret");
                let cross = BlobRef::new(
                    r.id,
                    r2.secret.clone(),
                    r.plaintext_hash,
                    h2(&blob),
                    r.size,
                    r.chunk_count,
                )
                .unwrap();
                assert!(open_blob(&cross, &blob).is_err());
                for i in (0..blob.len()).step_by(3) {
                    let mut bad = blob.clone();
                    bad[i] ^= 0x80;
                    let mut rb = r.clone();
                    rb.ciphertext_hash = h2(&bad);
                    assert!(open_blob(&rb, &bad).is_err(), "byte {i}");
                }
            });
        }
    }

    #[test]
    fn chunks_are_bound_to_their_place() {
        let bs = Key::from_bytes([4; 64]);
        let h = [0u8; 128];
        let c = seal_chunk(&bs, &[1; 16], &h, 0, 2, &[0u8; 256]).unwrap();
        assert!(open_chunk(&bs, &[1; 16], &h, 0, 2, &c).is_ok());
        assert!(open_chunk(&bs, &[1; 16], &h, 1, 2, &c).is_err());
        assert!(open_chunk(&bs, &[1; 16], &h, 0, 1, &c).is_err());
        assert!(open_chunk(&bs, &[2; 16], &h, 0, 2, &c).is_err());
    }
}
