//! Attachments: the files a snapshot's frames name, and reading one for the
//! writer, which reads a file twice (to hash it, then to seal it).

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::rc::Rc;
use std::time::Instant;

use inkluse_client::cancel::Cancel;
use inkluse_model::{descriptor, signal};
use inkluse_signal_backup::{Attachment, Folder, Part, Source};
use prost::Message;
use prost_reflect::{DynamicMessage, ReflectMessage, Value};

/// One file, however many frames name it.
#[derive(Debug, Clone)]
pub(crate) struct Pointer {
    pub plaintext_hash: [u8; 32],
    /// The local keys frames name it under; none when no frame had the file
    /// on the phone.
    pub keys: Vec<[u8; 64]>,
    pub size: u64,
    /// `LocatorInfo.key`, for Signal's media name.
    pub transit_key: Vec<u8>,
    /// The sent time of the newest message naming it; 0 for anything else.
    pub sent_ms: u64,
    pub content_type: String,
    pub file_name: String,
}

/// Every file a snapshot names, by Signal's plaintext hash.
#[derive(Default)]
pub(crate) struct Pointers {
    by_hash: HashMap<[u8; 32], Pointer>,
    /// Files this phone never downloaded: Signal names them by the digest
    /// of their encrypted form, and no plaintext hash; their sizes.
    never_downloaded: HashMap<Vec<u8>, u64>,
}

impl Pointers {
    /// Adds the files `frame` names at any depth (attachments, quotes, link
    /// previews, stickers, avatars, wallpapers). `frame` is a `Frame` as
    /// Signal wrote it. Whether it names any.
    pub fn add_frame(&mut self, frame: &[u8]) -> bool {
        let Ok(m) = DynamicMessage::decode(descriptor::message("Frame"), frame) else {
            return false;
        };
        let sent_ms = match signal::Frame::decode(frame).ok().and_then(|f| f.item) {
            Some(signal::frame::Item::ChatItem(i)) => i.date_sent,
            _ => 0,
        };
        let mut found = Vec::new();
        collect(&m, &mut found);
        let named = !found.is_empty();
        for f in found {
            self.add(f, sent_ms);
        }
        named
    }

    fn add(&mut self, f: signal::FilePointer, sent_ms: u64) {
        use signal::file_pointer::locator_info::IntegrityCheck;
        let Some(l) = f.locator_info else { return };
        let h = match l.integrity_check {
            Some(IntegrityCheck::PlaintextHash(h)) => h,
            Some(IntegrityCheck::EncryptedDigest(d)) => {
                self.never_downloaded.insert(d, u64::from(l.size));
                return;
            }
            None => return,
        };
        let Ok(hash) = <[u8; 32]>::try_from(h.as_slice()) else {
            return;
        };
        let key = l
            .local_key
            .as_deref()
            .and_then(|k| <[u8; 64]>::try_from(k).ok());
        let p = self.by_hash.entry(hash).or_insert_with(|| Pointer {
            plaintext_hash: hash,
            keys: Vec::new(),
            size: u64::from(l.size),
            transit_key: l.key.clone(),
            sent_ms,
            content_type: f.content_type.clone().unwrap_or_default(),
            file_name: f.file_name.clone().unwrap_or_default(),
        });
        p.sent_ms = p.sent_ms.max(sent_ms);
        if let Some(k) = key
            && !p.keys.contains(&k)
        {
            p.keys.push(k);
        }
    }

    /// Files named by plaintext hash.
    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Pointer> {
        self.by_hash.values()
    }

    /// Files this phone never downloaded, and their bytes.
    pub fn never_downloaded(&self) -> (u64, u64) {
        (
            self.never_downloaded.len() as u64,
            self.never_downloaded.values().sum(),
        )
    }

    /// Newest message first; `first`, the file of an unfinished upload,
    /// before all.
    pub fn in_order(self, first: Option<&[u8]>) -> Vec<Pointer> {
        let mut v: Vec<Pointer> = self.by_hash.into_values().collect();
        v.sort_by(|a, b| {
            let fa = first == Some(&a.plaintext_hash[..]);
            let fb = first == Some(&b.plaintext_hash[..]);
            fb.cmp(&fa)
                .then(b.sent_ms.cmp(&a.sent_ms))
                .then(a.plaintext_hash.cmp(&b.plaintext_hash))
        });
        v
    }
}

fn collect(m: &DynamicMessage, out: &mut Vec<signal::FilePointer>) {
    if m.descriptor().full_name() == "signal.backup.FilePointer" {
        if let Ok(p) = signal::FilePointer::decode(m.encode_to_vec().as_slice()) {
            out.push(p);
        }
        return;
    }
    for (_, v) in m.fields() {
        visit(v, out);
    }
}

fn visit(v: &Value, out: &mut Vec<signal::FilePointer>) {
    match v {
        Value::Message(m) => collect(m, out),
        Value::List(l) => l.iter().for_each(|v| visit(v, out)),
        Value::Map(m) => m.values().for_each(|v| visit(v, out)),
        _ => {}
    }
}

/// Why reading an attachment for the writer stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stopped {
    /// The file failed a rule of the reader.
    Source(inkluse_signal_backup::Error),
    Budget,
    Cancelled,
}

/// An attachment as a file the writer can rewind: every rewind opens it
/// again, so each read is checked by Signal's MAC and the plaintext hash.
/// Why a read failed is kept in `stopped`.
pub(crate) struct Reopen<'f, S> {
    pub folder: &'f Folder<S>,
    pub hash: [u8; 32],
    pub key: [u8; 64],
    pub size: u64,
    pub deadline: Option<Instant>,
    pub clock: &'f (dyn Fn() -> Instant + Send + Sync),
    pub cancel: &'f Cancel,
    pub stopped: Rc<RefCell<Option<Stopped>>>,
    pub file: Option<Attachment>,
}

impl<S: Source> Reopen<'_, S> {
    fn stop(&self, why: Stopped) -> io::Error {
        *self.stopped.borrow_mut() = Some(why);
        io::Error::other("attachment read stopped")
    }
}

impl<S: Source> Read for Reopen<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(self.stop(Stopped::Cancelled));
        }
        if self.deadline.is_some_and(|d| (self.clock)() >= d) {
            return Err(self.stop(Stopped::Budget));
        }
        if self.file.is_none() {
            let f = self
                .folder
                .attachment(&self.hash, &self.key, self.size)
                .map_err(|e| self.stop(Stopped::Source(e)))?;
            self.file = Some(f);
        }
        match self.file.as_mut().expect("opened").read(buf) {
            Ok(n) => Ok(n),
            Err(e) => {
                let e = inkluse_signal_backup::Error::from_io(&e, Part::Attachment);
                Err(self.stop(Stopped::Source(e)))
            }
        }
    }
}

impl<S: Source> Seek for Reopen<'_, S> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match pos {
            SeekFrom::End(0) => Ok(self.size),
            SeekFrom::Start(0) => {
                self.file = None;
                Ok(0)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "an attachment is read from its start",
            )),
        }
    }
}
