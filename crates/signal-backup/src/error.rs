use std::fmt;
use std::io;

/// The part of the folder a rule is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// A folder listing.
    Folder,
    /// A snapshot's `metadata`.
    Metadata,
    /// A snapshot's `main`.
    Main,
    /// A snapshot's `files`.
    Manifest,
    /// An attachment's file.
    Attachment,
}

impl Part {
    fn as_str(self) -> &'static str {
        match self {
            Part::Folder => "the folder",
            Part::Metadata => "the snapshot's metadata",
            Part::Main => "the snapshot's main file",
            Part::Manifest => "the snapshot's list of attachment files",
            Part::Attachment => "the attachment file",
        }
    }
}

/// Why something in the folder was not read. Each variant names the rule that
/// failed; none carries content, keys, or the name of an attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The recovery key has this many letters and digits, not 64.
    RecoveryKeyLength(usize),
    /// The recovery key holds a character that is not a letter, a digit, `=` or `#`.
    RecoveryKeyCharacter,
    /// The source holds no `SignalBackups` folder.
    NoBackupFolder,
    /// The folder holds no snapshot of the name asked for.
    NoSnapshot,
    /// A file the snapshot or the attachment needs is not there.
    Missing(Part),
    /// Reading failed with this kind of input/output error.
    Io(Part, io::ErrorKind),
    /// `metadata` is not a metadata message with a 12-byte IV and a 16-byte backup id.
    Metadata,
    /// `metadata` names a format version this reader does not know.
    MetadataVersion(u64),
    /// `main` starts with the forward-secrecy header, which a backup on the device does not carry.
    ForwardSecrecy,
    /// Shorter than its IV, one block and its MAC.
    TooShort(Part),
    /// The MAC does not match: the file is damaged, or it was written under another key.
    Mac(Part),
    /// The file is not the one that authenticated when it was opened.
    Changed(Part),
    /// The ciphertext is not a whole number of blocks, or its PKCS #7 padding is wrong.
    Ciphertext(Part),
    /// The decrypted `main` is not a gzip stream.
    Compression,
    /// Something other than zero bytes follows the gzip stream of `main`.
    Trailing,
    /// A frame or the whole decompressed `main` is longer than this reader
    /// reads.
    Limit,
    /// The leading message of `main` is not a `BackupInfo`.
    BackupInfo,
    /// A frame's length runs past the end of the stream, or its length prefix is malformed.
    Frame,
    /// `files` is not a list of length-prefixed attachment names.
    Manifest,
    /// The attachment decrypts to less than the size its message names.
    Size,
    /// The bytes after the attachment's content are not zero.
    Padding,
    /// The attachment's content does not hash to the plaintext hash its message names.
    Hash,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::RecoveryKeyLength(n) => write!(
                f,
                "the recovery key has {n} letters and digits; a recovery key has 64"
            ),
            Error::RecoveryKeyCharacter => f.write_str(
                "the recovery key holds a character other than letters, digits, spaces, = and #",
            ),
            Error::NoBackupFolder => f.write_str(
                "no SignalBackups folder: neither the chosen folder nor a SignalBackups folder in it \
                 holds a snapshot or a files folder",
            ),
            Error::NoSnapshot => f.write_str("the folder holds no snapshot of that name"),
            Error::Missing(p) => write!(f, "{} is missing", p.as_str()),
            Error::Io(p, kind) => write!(f, "reading {} failed: {kind}", p.as_str()),
            Error::Metadata => f.write_str(
                "the snapshot's metadata is not a metadata message with a 12-byte IV and a 16-byte \
                 backup id",
            ),
            Error::MetadataVersion(v) => write!(
                f,
                "the snapshot's metadata has format version {v}; this reader reads version 1"
            ),
            Error::ForwardSecrecy => f.write_str(
                "the snapshot's main file starts with the forward-secrecy header of a backup made for \
                 Signal's servers; a backup on the device has none",
            ),
            Error::TooShort(p) => write!(
                f,
                "{} is shorter than an IV, one block and a MAC",
                p.as_str()
            ),
            Error::Mac(p) => write!(
                f,
                "{} does not authenticate: it is damaged, or it was written under another key",
                p.as_str()
            ),
            Error::Changed(p) => write!(f, "{} changed while it was read", p.as_str()),
            Error::Ciphertext(p) => write!(
                f,
                "{} is not whole AES blocks with PKCS #7 padding",
                p.as_str()
            ),
            Error::Compression => {
                f.write_str("the snapshot's main file does not decompress as one gzip stream")
            }
            Error::Trailing => f.write_str(
                "the snapshot's main file holds other bytes than zero padding after its gzip stream",
            ),
            Error::Limit => f.write_str(
                "a frame of the snapshot's main file, or the whole file decompressed, is longer than \
                 this reader reads",
            ),
            Error::BackupInfo => {
                f.write_str("the snapshot's main file does not start with a BackupInfo message")
            }
            Error::Frame => f.write_str(
                "a frame of the snapshot's main file has a malformed length or runs past its end",
            ),
            Error::Manifest => f.write_str(
                "the snapshot's list of attachment files is not length-prefixed name entries",
            ),
            Error::Size => f.write_str(
                "the attachment file decrypts to less than the size its message names",
            ),
            Error::Padding => f.write_str("the attachment file's padding is not zero bytes"),
            Error::Hash => f.write_str(
                "the attachment file decrypts to other content than its message names",
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, e)
    }
}

impl Error {
    /// The error an [`io::Error`] carries when it came from this crate's
    /// readers, else the kind of input/output error it is, reading `part`.
    pub fn from_io(e: &io::Error, part: Part) -> Error {
        match e.get_ref().and_then(|i| i.downcast_ref::<Error>()) {
            Some(own) => own.clone(),
            None => Error::Io(part, e.kind()),
        }
    }
}
