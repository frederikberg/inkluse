//! The layer Signal's `main` file and attachment files share: an IV, then
//! AES-256-CBC with PKCS #7 padding, then HMAC-SHA-256 over IV and
//! ciphertext. Everything here streams; nothing holds more than one buffer.

use std::io::{self, Read};

use aes::cipher::{BlockModeDecrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::{Error, Part};

pub(crate) const IV_LEN: usize = 16;
pub(crate) const MAC_LEN: usize = 32;
const BLOCK: usize = 16;
const CHUNK: usize = 64 * 1024;

/// Hands out all of `inner` but its last `MAC_LEN` bytes, which it keeps.
pub(crate) struct Tail<R> {
    inner: R,
    buf: Box<[u8]>,
    start: usize,
    end: usize,
    eof: bool,
}

impl<R: Read> Tail<R> {
    pub fn new(inner: R) -> Self {
        Tail {
            inner,
            buf: vec![0; CHUNK + MAC_LEN].into_boxed_slice(),
            start: 0,
            end: 0,
            eof: false,
        }
    }

    /// The last `MAC_LEN` bytes, once everything before them was read;
    /// `None` before that or when the stream was shorter.
    pub fn tail(&self) -> Option<[u8; MAC_LEN]> {
        (self.eof && self.end - self.start == MAC_LEN)
            .then(|| self.buf[self.start..self.end].try_into().expect("MAC_LEN"))
    }
}

impl<R: Read> Read for Tail<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while !self.eof && self.end - self.start <= MAC_LEN {
            if self.end == self.buf.len() {
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            match self.inner.read(&mut self.buf[self.end..]) {
                Ok(0) => self.eof = true,
                Ok(n) => self.end += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        let n = (self.end - self.start)
            .saturating_sub(MAC_LEN)
            .min(out.len());
        out[..n].copy_from_slice(&self.buf[self.start..self.start + n]);
        self.start += n;
        Ok(n)
    }
}

/// Feeds every byte read through an HMAC-SHA-256.
pub(crate) struct MacReader<R> {
    inner: R,
    mac: Hmac<Sha256>,
}

impl<R: Read> MacReader<R> {
    pub fn new(inner: R, key: &[u8; 32]) -> Self {
        MacReader {
            inner,
            mac: Hmac::new_from_slice(key).expect("any key length"),
        }
    }

    pub fn into_parts(self) -> (R, Hmac<Sha256>) {
        (self.inner, self.mac)
    }
}

impl<R: Read> Read for MacReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(out)?;
        self.mac.update(&out[..n]);
        Ok(n)
    }
}

/// The MAC-covered bytes of a file, through the MAC.
pub(crate) type Covered<R> = MacReader<Tail<R>>;

pub(crate) fn covered<R: Read>(file: R, mac_key: &[u8; 32]) -> Covered<R> {
    MacReader::new(Tail::new(file), mac_key)
}

/// Whether everything read through `covered` matches `tag` and the file
/// still ends in it. `tag` is the file's own trailing MAC on the first pass,
/// the one recorded then on every later pass.
pub(crate) fn verify<R: Read>(covered: Covered<R>, tag: &[u8; MAC_LEN]) -> bool {
    let (tail, mac) = covered.into_parts();
    tail.tail().as_ref() == Some(tag) && mac.verify_slice(tag).is_ok()
}

/// Reads `file` through once and checks its trailing MAC. Returns the MAC.
pub(crate) fn authenticate<R: Read>(
    file: R,
    mac_key: &[u8; 32],
    part: Part,
) -> Result<[u8; MAC_LEN], Error> {
    let mut c = covered(file, mac_key);
    let len = io::copy(&mut c, &mut io::sink()).map_err(|e| Error::from_io(&e, part))?;
    let tag = c.inner.tail().ok_or(Error::TooShort(part))?;
    if len < (IV_LEN + BLOCK) as u64 {
        return Err(Error::TooShort(part));
    }
    if !verify(c, &tag) {
        return Err(Error::Mac(part));
    }
    Ok(tag)
}

/// Decrypts AES-256-CBC as it is read: the first 16 bytes of `inner` are the
/// IV, the PKCS #7 padding is checked and removed at the end.
pub(crate) struct CbcReader<R> {
    inner: Option<R>,
    key: [u8; 32],
    part: Part,
    dec: Option<cbc::Decryptor<aes::Aes256>>,
    /// Ciphertext not yet a whole block.
    carry: Vec<u8>,
    /// Plaintext ready to hand out.
    plain: Vec<u8>,
    at: usize,
    /// The last decrypted block, held until it is known whether it is the
    /// final one.
    last: Option<[u8; BLOCK]>,
    done: bool,
}

impl<R: Read> CbcReader<R> {
    pub fn new(inner: R, key: &[u8; 32], part: Part) -> Self {
        CbcReader {
            inner: Some(inner),
            key: *key,
            part,
            dec: None,
            carry: Vec::with_capacity(CHUNK + BLOCK),
            plain: Vec::with_capacity(CHUNK + BLOCK),
            at: 0,
            last: None,
            done: false,
        }
    }

    pub fn into_inner(mut self) -> R {
        self.inner.take().expect("present until into_inner")
    }

    fn inner(&mut self) -> &mut R {
        self.inner.as_mut().expect("present until into_inner")
    }

    fn fill(&mut self) -> io::Result<()> {
        let part = self.part;
        if self.dec.is_none() {
            let mut iv = [0u8; IV_LEN];
            self.inner()
                .read_exact(&mut iv)
                .map_err(|e| match e.kind() {
                    io::ErrorKind::UnexpectedEof => io::Error::from(Error::TooShort(part)),
                    _ => e,
                })?;
            self.dec = Some(
                cbc::Decryptor::<aes::Aes256>::new_from_slices(&self.key, &iv)
                    .expect("32-byte key, 16-byte IV"),
            );
        }
        self.plain.clear();
        self.at = 0;
        let had = self.carry.len();
        self.carry.resize(had + CHUNK, 0);
        let read = loop {
            let (inner, carry) = (self.inner.as_mut().expect("present"), &mut self.carry);
            match inner.read(&mut carry[had..]) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => break r,
            }
        };
        let n = match read {
            Ok(n) => n,
            Err(e) => {
                self.carry.truncate(had);
                return Err(e);
            }
        };
        self.carry.truncate(had + n);
        if n == 0 {
            self.done = true;
            let bad = || io::Error::from(Error::Ciphertext(part));
            if !self.carry.is_empty() {
                return Err(bad());
            }
            let last = self.last.take().ok_or_else(bad)?;
            let pad = usize::from(last[BLOCK - 1]);
            if pad == 0 || pad > BLOCK || last[BLOCK - pad..].iter().any(|&b| usize::from(b) != pad)
            {
                return Err(bad());
            }
            self.plain.extend_from_slice(&last[..BLOCK - pad]);
            return Ok(());
        }
        let whole = self.carry.len() / BLOCK * BLOCK;
        if whole == 0 {
            return Ok(());
        }
        let (blocks, _) = aes::Block::slice_as_chunks_mut(&mut self.carry[..whole]);
        self.dec.as_mut().expect("set above").decrypt_blocks(blocks);
        if let Some(prev) = self.last.take() {
            self.plain.extend_from_slice(&prev);
        }
        self.plain.extend_from_slice(&self.carry[..whole - BLOCK]);
        self.last = Some(self.carry[whole - BLOCK..whole].try_into().expect("BLOCK"));
        self.carry.drain(..whole);
        Ok(())
    }
}

impl<R: Read> Read for CbcReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.at == self.plain.len() {
            if self.done || out.is_empty() {
                return Ok(0);
            }
            self.fill()?;
        }
        let n = (self.plain.len() - self.at).min(out.len());
        out[..n].copy_from_slice(&self.plain[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

impl<R> Drop for CbcReader<R> {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
        self.plain.zeroize();
        self.carry.zeroize();
    }
}
