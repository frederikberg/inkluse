//! The writer half: a `SignalBackups` folder written the way Signal writes
//! one, for tests and fixtures. Deterministic: IVs and padding come from a
//! seed, so the same inputs give the same bytes.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use aes::cipher::{BlockCipherEncrypt, BlockModeEncrypt, KeyInit, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::folder::{FILES, MAIN, METADATA, METADATA_VERSION, ROOT};
use crate::keys::{BackupKey, local_media_name};

const BACKUP_ID_INFO: &[u8] = b"20241024_SIGNAL_BACKUP_ID:";
/// Signal pads a compressed `main` to at least this many bytes.
const MAIN_MIN_BYTES: u64 = 64 * 1024;

/// The backup id Signal derives for an account: HKDF-SHA-256 of the backup
/// key with `20241024_SIGNAL_BACKUP_ID:` and the account's ACI.
pub fn backup_id(key: &BackupKey, aci: &[u8; 16]) -> [u8; 16] {
    let mut id = [0u8; 16];
    Hkdf::<Sha256>::new(None, key.as_bytes())
        .expand_multi_info(&[BACKUP_ID_INFO, aci], &mut id)
        .expect("16 bytes");
    id
}

/// Signal's padded size of an attachment of `size` bytes: the smallest
/// `floor(1.05^n)` at or above it, `n` at least 129.
pub fn padded_size(size: u64) -> u64 {
    let n = if size == 0 {
        0
    } else {
        ((size as f64).ln() / 1.05f64.ln()).ceil() as i32
    };
    1.05f64.powi(n.max(129)).floor() as u64
}

/// One attachment as a message references it and the folder holds it.
#[derive(Debug, Clone)]
pub struct AttachmentFile {
    pub plaintext: Vec<u8>,
    /// `FilePointer.LocatorInfo.localKey`: AES key, then HMAC key.
    pub local_key: [u8; 64],
}

impl AttachmentFile {
    /// `FilePointer.LocatorInfo.plaintextHash`.
    pub fn plaintext_hash(&self) -> [u8; 32] {
        Sha256::digest(&self.plaintext).into()
    }

    /// Its file name in `files/`.
    pub fn name(&self) -> String {
        local_media_name(&self.plaintext_hash(), &self.local_key)
    }
}

/// Writes into `<parent>/SignalBackups`.
pub struct Writer {
    root: PathBuf,
    key: BackupKey,
    backup_id: [u8; 16],
    seed: [u8; 32],
}

impl Writer {
    /// Creates `<parent>/SignalBackups/files` if needed.
    pub fn new(
        parent: &Path,
        key: BackupKey,
        backup_id: [u8; 16],
        seed: [u8; 32],
    ) -> io::Result<Self> {
        let root = parent.join(ROOT);
        fs::create_dir_all(root.join(FILES))?;
        Ok(Writer {
            root,
            key,
            backup_id,
            seed,
        })
    }

    /// The `SignalBackups` folder.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn derive<const N: usize>(&self, what: &[u8]) -> [u8; N] {
        let mut h = Sha256::new();
        h.update(self.seed);
        h.update(what);
        h.finalize()[..N].try_into().expect("N ≤ 32")
    }

    /// Writes an attachment's file, unless the folder holds it already:
    /// IV, AES-256-CBC of the content zero-padded to [`padded_size`], HMAC.
    /// Returns its path.
    pub fn attachment(&self, a: &AttachmentFile) -> io::Result<PathBuf> {
        let name = a.name();
        let dir = self.root.join(FILES).join(&name[..2]);
        let path = dir.join(&name);
        if path.exists() {
            return Ok(path);
        }
        fs::create_dir_all(&dir)?;
        let (aes, mac) = a.local_key.split_at(32);
        let mut w = CbcWriter::new(
            MacWriter::new(io::BufWriter::new(fs::File::create(&path)?), mac),
            aes.try_into().expect("32 bytes"),
            self.derive(name.as_bytes()),
        )?;
        w.write_all(&a.plaintext)?;
        let padding = padded_size(a.plaintext.len() as u64) - a.plaintext.len() as u64;
        io::copy(&mut io::repeat(0).take(padding), &mut w)?;
        let (mut out, tag) = w.finish()?.finish();
        out.write_all(&tag)?;
        out.flush()?;
        Ok(path)
    }

    /// Writes snapshot `name` (`signal-backup-…`, or any other folder name):
    /// its `metadata`, `main` from `messages` (`BackupInfo` first, then every
    /// frame, each encoded), and, unless `attachments` is `None` as while
    /// Signal is still writing attachments, `files` listing them by file
    /// name. Returns its folder.
    pub fn snapshot<I, M>(
        &self,
        name: &str,
        messages: I,
        attachments: Option<&[String]>,
    ) -> io::Result<PathBuf>
    where
        I: IntoIterator<Item = M>,
        M: AsRef<[u8]>,
    {
        let dir = self.root.join(name);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join(METADATA), self.metadata(name))?;
        let file = io::BufWriter::new(fs::File::create(dir.join(MAIN))?);
        let mut out = main_file(
            file,
            &self.key,
            &self.backup_id,
            self.derive(format!("{name}/main").as_bytes()),
            u64::from(u16::from_be_bytes(
                self.derive(format!("{name}/padding").as_bytes()),
            )) % 4096,
            messages,
        )?;
        out.flush()?;
        let Some(attachments) = attachments else {
            return Ok(dir);
        };
        let mut manifest = Vec::new();
        for a in attachments {
            let mut entry = Vec::new();
            field_bytes(1, a.as_bytes(), &mut entry);
            varint(entry.len() as u64, &mut manifest);
            manifest.extend_from_slice(&entry);
        }
        fs::write(dir.join(FILES), manifest)?;
        Ok(dir)
    }

    /// `metadata`: version 1 and the backup id under AES-256-CTR with the
    /// local metadata key, a 12-byte IV and a 32-bit counter from 0.
    fn metadata(&self, name: &str) -> Vec<u8> {
        let iv: [u8; 12] = self.derive(format!("{name}/metadata").as_bytes());
        let mut block = aes::Block::default();
        block[..12].copy_from_slice(&iv);
        aes::Aes256::new_from_slice(self.key.metadata_key().as_slice())
            .expect("32-byte key")
            .encrypt_block(&mut block);
        let mut id = self.backup_id;
        for (b, k) in id.iter_mut().zip(block.iter()) {
            *b ^= k;
        }
        let mut encrypted = Vec::new();
        field_bytes(1, &iv, &mut encrypted);
        field_bytes(2, &id, &mut encrypted);
        let mut out = Vec::new();
        varint(8, &mut out);
        varint(METADATA_VERSION, &mut out);
        field_bytes(2, &encrypted, &mut out);
        out
    }
}

/// A `main` file into `out`: every message length-prefixed, gzip, zero
/// padding up to at least 64 KiB plus `extra_padding` bytes, IV,
/// AES-256-CBC, HMAC-SHA-256, all under the keys of `key` and `backup_id`.
pub fn main_file<W, I, M>(
    out: W,
    key: &BackupKey,
    backup_id: &[u8; 16],
    iv: [u8; 16],
    extra_padding: u64,
    messages: I,
) -> io::Result<W>
where
    W: Write,
    I: IntoIterator<Item = M>,
    M: AsRef<[u8]>,
{
    let keys = key.main_keys(backup_id);
    let cbc = CbcWriter::new(MacWriter::new(out, &keys.hmac), &keys.aes, iv)?;
    let mut gz = flate2::write::GzEncoder::new(cbc, flate2::Compression::default());
    let mut prefix = Vec::with_capacity(10);
    for m in messages {
        let m = m.as_ref();
        prefix.clear();
        varint(m.len() as u64, &mut prefix);
        gz.write_all(&prefix)?;
        gz.write_all(m)?;
    }
    let mut cbc = gz.finish()?;
    let padding = MAIN_MIN_BYTES.saturating_sub(cbc.written) + extra_padding;
    io::copy(&mut io::repeat(0).take(padding), &mut cbc)?;
    let (mut out, tag) = cbc.finish()?.finish();
    out.write_all(&tag)?;
    Ok(out)
}

/// HMAC-SHA-256 over everything written through it.
struct MacWriter<W> {
    inner: W,
    mac: Hmac<Sha256>,
}

impl<W: Write> MacWriter<W> {
    fn new(inner: W, key: &[u8]) -> Self {
        MacWriter {
            inner,
            mac: <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("any key length"),
        }
    }

    fn finish(self) -> (W, [u8; 32]) {
        (self.inner, self.mac.finalize().into_bytes().into())
    }
}

impl<W: Write> Write for MacWriter<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(b)?;
        self.mac.update(&b[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// IV, then AES-256-CBC of what is written; PKCS #7 at [`CbcWriter::finish`].
struct CbcWriter<W> {
    inner: W,
    enc: cbc::Encryptor<aes::Aes256>,
    carry: Vec<u8>,
    written: u64,
}

impl<W: Write> CbcWriter<W> {
    fn new(mut inner: W, key: &[u8; 32], iv: [u8; 16]) -> io::Result<Self> {
        inner.write_all(&iv)?;
        Ok(CbcWriter {
            inner,
            enc: cbc::Encryptor::new_from_slices(key, &iv).expect("32-byte key, 16-byte IV"),
            carry: Vec::new(),
            written: 0,
        })
    }

    fn encrypt_whole(&mut self) -> io::Result<()> {
        let whole = self.carry.len() / 16 * 16;
        let (blocks, _) = aes::Block::slice_as_chunks_mut(&mut self.carry[..whole]);
        self.enc.encrypt_blocks(blocks);
        self.inner.write_all(&self.carry[..whole])?;
        self.carry.drain(..whole);
        Ok(())
    }

    fn finish(mut self) -> io::Result<W> {
        let pad = 16 - self.carry.len() % 16;
        self.carry.extend(std::iter::repeat_n(pad as u8, pad));
        self.encrypt_whole()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for CbcWriter<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.carry.extend_from_slice(b);
        self.written += b.len() as u64;
        if self.carry.len() >= 64 * 1024 {
            self.encrypt_whole()?;
        }
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn field_bytes(number: u64, content: &[u8], out: &mut Vec<u8>) {
    varint(number << 3 | 2, out);
    varint(content.len() as u64, out);
    out.extend_from_slice(content);
}
