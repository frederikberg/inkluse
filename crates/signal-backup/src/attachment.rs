use std::io::{self, Read};

use sha2::{Digest, Sha256};

use crate::source::SourceFile;
use crate::stream::{self, CbcReader, Covered, MAC_LEN};
use crate::{Error, Part};

/// An attachment's content, decrypted as it is read (see
/// [`Folder::attachment`](crate::Folder::attachment)). The read that
/// delivers its last byte fails instead unless every check holds, so a
/// consumer that reads to the end has seen nothing unverified.
pub struct Attachment {
    cbc: Option<CbcReader<Covered<Box<dyn SourceFile>>>>,
    tag: [u8; MAC_LEN],
    size: u64,
    delivered: u64,
    sha: Sha256,
    hash: [u8; 32],
    /// Once a read failed, every later one fails alike.
    failed: Option<Error>,
}

impl Attachment {
    pub(crate) fn new(
        file: Box<dyn SourceFile>,
        local_key: &[u8; 64],
        tag: [u8; MAC_LEN],
        size: u64,
        hash: [u8; 32],
    ) -> Self {
        let aes: [u8; 32] = local_key[..32].try_into().expect("32 bytes");
        let mac: [u8; 32] = local_key[32..].try_into().expect("32 bytes");
        Attachment {
            cbc: Some(CbcReader::new(
                stream::covered(file, &mac),
                &aes,
                Part::Attachment,
            )),
            tag,
            size,
            delivered: 0,
            sha: Sha256::new(),
            hash,
            failed: None,
        }
    }

    /// The content's size, as its message names it.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Reads the padding through, then checks MAC and hash.
    fn finish(&mut self) -> Result<(), Error> {
        let mut cbc = self.cbc.take().expect("checked by the caller");
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = cbc
                .read(&mut buf)
                .map_err(|e| Error::from_io(&e, Part::Attachment))?;
            if n == 0 {
                break;
            }
            if buf[..n].iter().any(|&b| b != 0) {
                return Err(Error::Padding);
            }
        }
        if !stream::verify(cbc.into_inner(), &self.tag) {
            return Err(Error::Changed(Part::Attachment));
        }
        if self.sha.clone().finalize().as_slice() != self.hash {
            return Err(Error::Hash);
        }
        Ok(())
    }
}

impl Read for Attachment {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if let Some(e) = &self.failed {
            return Err(e.clone().into());
        }
        let r = self.step(out);
        if let Err(e) = &r {
            self.cbc = None;
            self.failed = Some(e.clone());
        }
        r.map_err(io::Error::from)
    }
}

impl Attachment {
    fn step(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        let Some(cbc) = self.cbc.as_mut() else {
            return Ok(0);
        };
        if self.delivered == self.size {
            self.finish()?;
            return Ok(0);
        }
        if out.is_empty() {
            return Ok(0);
        }
        let left = usize::try_from(self.size - self.delivered).unwrap_or(usize::MAX);
        let want = out.len().min(left);
        let n = cbc
            .read(&mut out[..want])
            .map_err(|e| Error::from_io(&e, Part::Attachment))?;
        if n == 0 {
            return Err(Error::Size);
        }
        self.sha.update(&out[..n]);
        self.delivered += n as u64;
        if self.delivered == self.size {
            self.finish()?;
        }
        Ok(n)
    }
}
