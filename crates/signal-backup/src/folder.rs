use std::io::{self, BufReader, Read, Seek, SeekFrom};

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use flate2::bufread::GzDecoder;

use crate::attachment::Attachment;
use crate::keys::{BackupKey, MainKeys, local_media_name};
use crate::source::{Source, SourceFile};
use crate::stream::{self, CbcReader, Covered, MAC_LEN};
use crate::wire::{self, Value};
use crate::{Error, Part};

pub const ROOT: &str = "SignalBackups";
pub const SNAPSHOT_PREFIX: &str = "signal-backup-";
/// What Signal for Android appends to a snapshot's name while it writes it.
pub const WRITING_SUFFIX: &str = "-tmp";
pub(crate) const FILES: &str = "files";
pub(crate) const METADATA: &str = "metadata";
pub(crate) const MAIN: &str = "main";
/// The newest `metadata` format version this reader knows.
pub const METADATA_VERSION: u64 = 1;
/// The start of a `main` file made for Signal's servers with forward secrecy.
pub const FORWARD_SECRECY_MAGIC: &[u8; 8] = b"SBACKUP\x01";
/// A `metadata` file is a few dozen bytes; one longer than this is refused
/// unread.
const METADATA_MAX: u64 = 4096;
/// An entry of `files` holds one attachment name of 64 characters.
const MANIFEST_ENTRY_MAX: u64 = 4096;

/// The bounds of what a pass over `main` reads, checked before memory is
/// taken for it. The caller supplies them from its configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The longest frame; a longer length prefix is refused unread.
    pub frame_bytes: u64,
    /// The most one pass decompresses.
    pub decompressed_bytes: u64,
}

/// A `SignalBackups` folder, reached through a [`Source`].
pub struct Folder<S> {
    source: S,
    limits: Limits,
    /// The folder's path in the source: `SignalBackups`, or empty when the
    /// source is that folder itself.
    base: String,
}

/// One snapshot as listed: what its folder holds, nothing read yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotEntry {
    /// The folder's name, `signal-backup-<yyyy-MM-dd-HH-mm-ss>` and nothing
    /// after it.
    pub name: String,
    /// The UTC time in its name, in milliseconds since the Unix epoch. Not
    /// authenticated: order by [`Snapshot::backup_time_ms`].
    pub named_at_ms: i64,
    pub has_metadata: bool,
    pub has_main: bool,
    /// Signal writes `files` last, after every attachment: its marker that
    /// the snapshot is complete.
    pub has_manifest: bool,
}

/// How far Signal got with a snapshot that opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    /// Its `files` manifest exists: every attachment is written.
    Complete,
    /// `main` authenticates but there is no manifest yet: the text is
    /// readable, Signal is still writing attachments.
    MediaPending,
}

/// What opening a snapshot found.
// Returned once per opening and matched at once: a box would buy nothing.
#[allow(clippy::large_enum_variant)]
pub enum Opened<'f, S> {
    Ready(Snapshot<'f, S>),
    /// A snapshot without its manifest whose `metadata` or `main` is missing
    /// or does not authenticate yet: Signal is still writing it.
    NotReady,
}

impl<S: Source> Folder<S> {
    /// The `SignalBackups` folder in `source`, or `source` itself when it is
    /// that folder: a folder holding a `files` folder or a snapshot.
    pub fn locate(source: S, limits: Limits) -> Result<Self, Error> {
        let top = list(&source, "")?;
        if top.iter().any(|e| e.is_dir && e.name == ROOT) {
            return Ok(Folder {
                source,
                limits,
                base: ROOT.to_owned(),
            });
        }
        if top
            .iter()
            .any(|e| e.is_dir && (e.name == FILES || snapshot_time_ms(&e.name).is_some()))
        {
            return Ok(Folder {
                source,
                limits,
                base: String::new(),
            });
        }
        Err(Error::NoBackupFolder)
    }

    fn path(&self, rel: &str) -> String {
        if self.base.is_empty() {
            rel.to_owned()
        } else {
            format!("{}/{rel}", self.base)
        }
    }

    /// The snapshots by the time in their names, newest first. A folder
    /// whose name is not exactly a snapshot name (Android's
    /// `signal-backup-<date>-tmp` while it writes) is not listed, nor one
    /// Signal removed between the two listings.
    pub fn snapshots(&self) -> Result<Vec<SnapshotEntry>, Error> {
        let mut out = Vec::new();
        for e in list(&self.source, &self.base)? {
            let Some(named_at_ms) = snapshot_time_ms(&e.name).filter(|_| e.is_dir) else {
                continue;
            };
            let inside = match list(&self.source, &self.path(&e.name)) {
                Err(Error::Io(_, io::ErrorKind::NotFound)) => continue,
                other => other?,
            };
            let has = |n: &str| inside.iter().any(|f| !f.is_dir && f.name == n);
            out.push(SnapshotEntry {
                has_metadata: has(METADATA),
                has_main: has(MAIN),
                has_manifest: has(FILES),
                name: e.name,
                named_at_ms,
            });
        }
        out.sort_by_key(|e| std::cmp::Reverse(e.named_at_ms));
        Ok(out)
    }

    /// The time in the name of the newest snapshot Signal for Android is
    /// still writing: a folder `signal-backup-<date>-tmp`, renamed to the
    /// snapshot's name once it is written. Such a folder is never opened:
    /// its `main` is not final until the rename.
    pub fn being_written(&self) -> Result<Option<i64>, Error> {
        Ok(list(&self.source, &self.base)?
            .into_iter()
            .filter(|e| e.is_dir)
            .filter_map(|e| snapshot_time_ms(e.name.strip_suffix(WRITING_SUFFIX)?))
            .max())
    }

    /// Opens snapshot `name`: reads the backup id from its `metadata`,
    /// derives `main`'s keys from it and `key`, opens `main` once and checks
    /// its MAC over the whole file before reading its leading `BackupInfo`.
    /// The snapshot keeps that handle for every later pass. A snapshot
    /// without its manifest that fails on a missing file or on its MAC is
    /// [`Opened::NotReady`]; with its manifest, that is an error.
    pub fn open(&self, name: &str, key: &BackupKey) -> Result<Opened<'_, S>, Error> {
        self.open_known(name, key, None)
    }

    /// [`Folder::open`], except that when `main` ends in `known`, the MAC of
    /// a file the caller authenticated before, the reading of the whole file
    /// on opening is skipped. Every pass still checks against `known`, so a
    /// different file under the same tag fails its first pass; until then,
    /// [`Snapshot::backup_info`] is as read, not authenticated.
    pub fn open_known(
        &self,
        name: &str,
        key: &BackupKey,
        known: Option<&[u8; MAC_LEN]>,
    ) -> Result<Opened<'_, S>, Error> {
        let entry = self
            .snapshots()?
            .into_iter()
            .find(|e| e.name == name)
            .ok_or(Error::NoSnapshot)?;
        let readiness = if entry.has_manifest {
            Readiness::Complete
        } else {
            Readiness::MediaPending
        };
        match self.open_entry(&entry, key, readiness, known) {
            Err(Error::Missing(_) | Error::Mac(_) | Error::TooShort(_))
                if readiness == Readiness::MediaPending =>
            {
                Ok(Opened::NotReady)
            }
            r => r.map(Opened::Ready),
        }
    }

    fn open_entry(
        &self,
        entry: &SnapshotEntry,
        key: &BackupKey,
        readiness: Readiness,
        known: Option<&[u8; MAC_LEN]>,
    ) -> Result<Snapshot<'_, S>, Error> {
        let dir = self.path(&entry.name);
        let (version, backup_id) = self.read_metadata(&format!("{dir}/{METADATA}"), key)?;
        let keys = key.main_keys(&backup_id);
        let mut main = open(&self.source, &format!("{dir}/{MAIN}"), Part::Main)?;
        let mut head = Vec::with_capacity(FORWARD_SECRECY_MAGIC.len());
        (&mut main)
            .take(FORWARD_SECRECY_MAGIC.len() as u64)
            .read_to_end(&mut head)
            .map_err(|e| Error::Io(Part::Main, e.kind()))?;
        if head == FORWARD_SECRECY_MAGIC {
            return Err(Error::ForwardSecrecy);
        }
        let tag = match known {
            Some(known) if trailing_tag(&mut main)? == *known => *known,
            _ => {
                rewind(&mut main, Part::Main)?;
                stream::authenticate(&mut main, &keys.hmac, Part::Main)?
            }
        };
        let mut snapshot = Snapshot {
            folder: self,
            name: entry.name.clone(),
            readiness,
            main,
            keys,
            tag,
            version,
            backup_id,
            backup_info: Vec::new(),
            backup_time_ms: 0,
        };
        let mut pass = snapshot.pass()?;
        let info = pass.next_message()?.ok_or(Error::Frame)?;
        drop(pass);
        snapshot.backup_time_ms = wire::fields(&info)
            .ok_or(Error::BackupInfo)?
            .into_iter()
            .find_map(|(n, v)| match (n, v) {
                (2, Value::Varint(t)) => Some(t),
                _ => None,
            })
            .unwrap_or(0);
        snapshot.backup_info = info;
        Ok(snapshot)
    }

    /// The last 32 bytes of snapshot `name`'s `main`: its MAC, read without
    /// reading the file, to recognise a snapshot authenticated before.
    pub fn main_tag(&self, name: &str) -> Result<[u8; MAC_LEN], Error> {
        if snapshot_time_ms(name).is_none() {
            return Err(Error::NoSnapshot);
        }
        let mut main = open(
            &self.source,
            &self.path(&format!("{name}/{MAIN}")),
            Part::Main,
        )?;
        trailing_tag(&mut main)
    }

    /// The snapshot Signal made last that opens: every listed one opened,
    /// the greatest authenticated `BackupInfo.backupTimeMs` wins. `None`
    /// when none is ready. Costs one full read of every candidate's `main`.
    pub fn newest(&self, key: &BackupKey) -> Result<Option<Snapshot<'_, S>>, Error> {
        let mut best: Option<Snapshot<'_, S>> = None;
        for e in self.snapshots()? {
            if let Opened::Ready(s) = self.open(&e.name, key)? {
                if best
                    .as_ref()
                    .is_none_or(|b| s.backup_time_ms > b.backup_time_ms)
                {
                    best = Some(s);
                }
            }
        }
        Ok(best)
    }

    fn read_metadata(&self, path: &str, key: &BackupKey) -> Result<(u64, [u8; 16]), Error> {
        let mut bytes = Vec::new();
        open(&self.source, path, Part::Metadata)?
            .take(METADATA_MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| Error::Io(Part::Metadata, e.kind()))?;
        if bytes.len() as u64 > METADATA_MAX {
            return Err(Error::Metadata);
        }
        let (mut version, mut encrypted) = (0, None);
        for (number, value) in wire::fields(&bytes).ok_or(Error::Metadata)? {
            match (number, value) {
                (1, Value::Varint(v)) => version = v,
                (2, Value::Bytes(b)) => encrypted = Some(b),
                _ => {}
            }
        }
        if version > METADATA_VERSION {
            return Err(Error::MetadataVersion(version));
        }
        let (mut iv, mut id) = (None, None);
        for (number, value) in
            wire::fields(encrypted.ok_or(Error::Metadata)?).ok_or(Error::Metadata)?
        {
            match (number, value) {
                (1, Value::Bytes(b)) => iv = Some(b),
                (2, Value::Bytes(b)) => id = Some(b),
                _ => {}
            }
        }
        let iv: [u8; 12] = iv.and_then(|b| b.try_into().ok()).ok_or(Error::Metadata)?;
        let mut id: [u8; 16] = id.and_then(|b| b.try_into().ok()).ok_or(Error::Metadata)?;
        // AES-256-CTR with the IV and a 32-bit big-endian counter from 0: the
        // id is one block, so it is XORed with the encryption of IV ‖ 0.
        let mut block = aes::Block::default();
        block[..12].copy_from_slice(&iv);
        aes::Aes256::new_from_slice(key.metadata_key().as_slice())
            .expect("32-byte key")
            .encrypt_block(&mut block);
        for (b, k) in id.iter_mut().zip(block.iter()) {
            *b ^= k;
        }
        Ok((version, id))
    }

    /// An attachment's file, its MAC checked before anything is decrypted.
    /// `size` and `plaintext_hash` are what its message names
    /// (`FilePointer.LocatorInfo.size`, `.plaintextHash`); the reader yields
    /// exactly `size` bytes and fails at the last of them unless they hash to
    /// `plaintext_hash`, the padding after them is zero and the file is still
    /// the one that authenticated. [`Error::Missing`] when the folder does not
    /// hold it.
    pub fn attachment(
        &self,
        plaintext_hash: &[u8; 32],
        local_key: &[u8; 64],
        size: u64,
    ) -> Result<Attachment, Error> {
        let name = local_media_name(plaintext_hash, local_key);
        let path = self.path(&format!("{FILES}/{}/{name}", &name[..2]));
        let mac_key: [u8; 32] = local_key[32..].try_into().expect("32 bytes");
        let mut file = open(&self.source, &path, Part::Attachment)?;
        let tag = stream::authenticate(&mut file, &mac_key, Part::Attachment)?;
        rewind(&mut file, Part::Attachment)?;
        Ok(Attachment::new(file, local_key, tag, size, *plaintext_hash))
    }
}

/// One snapshot, its `main` authenticated and held open.
pub struct Snapshot<'f, S> {
    folder: &'f Folder<S>,
    name: String,
    readiness: Readiness,
    main: Box<dyn SourceFile>,
    keys: MainKeys,
    tag: [u8; MAC_LEN],
    version: u64,
    backup_id: [u8; 16],
    backup_info: Vec<u8>,
    backup_time_ms: u64,
}

impl<S: Source> Snapshot<'_, S> {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `main`'s MAC: what every pass is checked against.
    pub fn tag(&self) -> &[u8; MAC_LEN] {
        &self.tag
    }

    /// Whether its manifest existed when it was opened.
    pub fn readiness(&self) -> Readiness {
        self.readiness
    }

    /// The format version `metadata` names.
    pub fn metadata_version(&self) -> u64 {
        self.version
    }

    /// The backup id `metadata` holds: Signal derives it from the backup key
    /// and the account, so it stands for the account, which the backup does
    /// not name otherwise.
    pub fn backup_id(&self) -> &[u8; 16] {
        &self.backup_id
    }

    /// The leading message of `main`, a `BackupInfo`, as encoded.
    pub fn backup_info(&self) -> &[u8] {
        &self.backup_info
    }

    /// `BackupInfo.backupTimeMs`: when Signal made the snapshot, as
    /// authenticated with `main`.
    pub fn backup_time_ms(&self) -> u64 {
        self.backup_time_ms
    }

    /// A pass over `main`'s frames after the `BackupInfo`, from the start of
    /// the handle opened with the snapshot, one at a time. The pass
    /// recomputes the MAC as it goes and ends in [`Error::Changed`] unless
    /// it equals the one `main` authenticated with on opening, so a pass
    /// counts only when its iterator ended without an error.
    pub fn frames(&mut self) -> Result<Frames<'_>, Error> {
        let mut pass = self.pass()?;
        pass.next_message()?.ok_or(Error::Frame)?;
        Ok(pass)
    }

    fn pass(&mut self) -> Result<Frames<'_>, Error> {
        rewind(&mut self.main, Part::Main)?;
        let cbc = CbcReader::new(
            stream::covered(&mut self.main, &self.keys.hmac),
            &self.keys.aes,
            Part::Main,
        );
        Ok(Frames {
            reader: Some(BufReader::new(GzDecoder::new(BufReader::new(cbc)))),
            tag: self.tag,
            limits: self.folder.limits,
            total: 0,
        })
    }

    /// The attachment names in the snapshot's `files`, one at a time;
    /// `None` when the snapshot has no such file. Signal does not
    /// authenticate this list.
    pub fn manifest(&self) -> Result<Option<Manifest>, Error> {
        let path = self.folder.path(&format!("{}/{FILES}", self.name));
        match self.folder.source.open(&path) {
            Ok(f) => Ok(Some(Manifest {
                reader: Some(BufReader::new(f)),
            })),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Io(Part::Manifest, e.kind())),
        }
    }
}

type MainReader<'a> =
    BufReader<GzDecoder<BufReader<CbcReader<Covered<&'a mut Box<dyn SourceFile>>>>>>;

/// The messages of one pass over `main`, as encoded. Ends after the last
/// frame once the MAC of everything read matched; after an error it yields
/// nothing more.
pub struct Frames<'a> {
    reader: Option<MainReader<'a>>,
    tag: [u8; MAC_LEN],
    limits: Limits,
    /// Bytes decompressed so far.
    total: u64,
}

impl Frames<'_> {
    fn next_message(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let Some(r) = self.reader.as_mut() else {
            return Ok(None);
        };
        let len = match wire::read_len(r) {
            Ok(Some(len)) => len,
            Ok(None) => return self.finish().map(|()| None),
            Err(e) => return Err(main_error(&e, Error::Frame)),
        };
        self.total += len + 1;
        if len > self.limits.frame_bytes || self.total > self.limits.decompressed_bytes {
            return Err(Error::Limit);
        }
        let mut frame = Vec::new();
        r.take(len)
            .read_to_end(&mut frame)
            .map_err(|e| main_error(&e, Error::Compression))?;
        if frame.len() as u64 != len {
            return Err(Error::Frame);
        }
        Ok(Some(frame))
    }

    /// Reads what follows the gzip stream through the MAC: Signal pads it
    /// with zero bytes, anything else there is refused. Then compares.
    fn finish(&mut self) -> Result<(), Error> {
        let r = self.reader.take().expect("checked by the caller");
        let mut rest = r.into_inner().into_inner();
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = rest
                .read(&mut buf)
                .map_err(|e| main_error(&e, Error::Compression))?;
            if n == 0 {
                break;
            }
            if buf[..n].iter().any(|&b| b != 0) {
                return Err(Error::Trailing);
            }
        }
        if !stream::verify(rest.into_inner().into_inner(), &self.tag) {
            return Err(Error::Changed(Part::Main));
        }
        Ok(())
    }
}

impl Iterator for Frames<'_> {
    type Item = Result<Vec<u8>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let r = self.next_message();
        if r.is_err() {
            self.reader = None;
        }
        r.transpose()
    }
}

/// An error out of the decompressor: this crate's own when one of its
/// readers raised it, `corrupt` for the decompressor's verdict on the bytes,
/// else the input/output error reading `main`.
fn main_error(e: &io::Error, corrupt: Error) -> Error {
    match Error::from_io(e, Part::Main) {
        Error::Io(
            _,
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput | io::ErrorKind::UnexpectedEof,
        ) => corrupt,
        other => other,
    }
}

/// The attachment names of a snapshot's `files`.
pub struct Manifest {
    reader: Option<BufReader<Box<dyn SourceFile>>>,
}

impl Manifest {
    fn next_name(&mut self) -> Result<Option<String>, Error> {
        loop {
            let Some(r) = self.reader.as_mut() else {
                return Ok(None);
            };
            let io = |e: io::Error| match e.kind() {
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => Error::Manifest,
                k => Error::Io(Part::Manifest, k),
            };
            let Some(len) = wire::read_len(r).map_err(io)? else {
                self.reader = None;
                return Ok(None);
            };
            if len > MANIFEST_ENTRY_MAX {
                return Err(Error::Manifest);
            }
            let mut entry = vec![0u8; len as usize];
            r.read_exact(&mut entry).map_err(io)?;
            let mut name = None;
            for (number, value) in wire::fields(&entry).ok_or(Error::Manifest)? {
                if let (1, Value::Bytes(b)) = (number, value) {
                    name = Some(String::from_utf8(b.to_vec()).map_err(|_| Error::Manifest)?);
                }
            }
            // An entry without a name says nothing; Signal skips it too.
            if let Some(name) = name {
                return Ok(Some(name));
            }
        }
    }
}

impl Iterator for Manifest {
    type Item = Result<String, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let r = self.next_name();
        if r.is_err() {
            self.reader = None;
        }
        r.transpose()
    }
}

fn list<S: Source>(source: &S, dir: &str) -> Result<Vec<crate::Entry>, Error> {
    source
        .list(dir)
        .map_err(|e| Error::Io(Part::Folder, e.kind()))
}

/// The last `MAC_LEN` bytes of a file.
fn trailing_tag(file: &mut Box<dyn SourceFile>) -> Result<[u8; MAC_LEN], Error> {
    let io = |e: io::Error| match e.kind() {
        io::ErrorKind::InvalidInput | io::ErrorKind::UnexpectedEof => Error::TooShort(Part::Main),
        k => Error::Io(Part::Main, k),
    };
    file.seek(SeekFrom::End(-(MAC_LEN as i64))).map_err(io)?;
    let mut tag = [0u8; MAC_LEN];
    file.read_exact(&mut tag).map_err(io)?;
    Ok(tag)
}

fn rewind(file: &mut Box<dyn SourceFile>, part: Part) -> Result<(), Error> {
    file.seek(SeekFrom::Start(0))
        .map(|_| ())
        .map_err(|e| Error::Io(part, e.kind()))
}

fn open<S: Source>(source: &S, path: &str, part: Part) -> Result<Box<dyn SourceFile>, Error> {
    source.open(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => Error::Missing(part),
        k => Error::Io(part, k),
    })
}

/// The time in a snapshot's name `signal-backup-<yyyy-MM-dd-HH-mm-ss>`, UTC,
/// in milliseconds since the Unix epoch; `None` for any other name.
pub fn snapshot_time_ms(name: &str) -> Option<i64> {
    let t = name.strip_prefix(SNAPSHOT_PREFIX)?.as_bytes();
    if t.len() != 19 {
        return None;
    }
    let num = |at: usize, len: usize| -> Option<i64> {
        let s = t.get(at..at + len)?;
        s.iter()
            .all(u8::is_ascii_digit)
            .then(|| s.iter().fold(0i64, |v, d| v * 10 + i64::from(d - b'0')))
    };
    if [4, 7, 10, 13, 16].iter().any(|&i| t[i] != b'-') {
        return None;
    }
    let (y, mo, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (h, mi, s) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let month_days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mo)
        || d < 1
        || d > month_days[mo as usize - 1]
        || h > 23
        || mi > 59
        || s > 59
    {
        return None;
    }
    // Days from 1970-01-01 to the date (Howard Hinnant's days_from_civil).
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((mo + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 24 + h) * 60 + mi) * 60_000 + s * 1000)
}
