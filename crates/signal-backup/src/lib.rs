//! Reads the backup folder Signal writes on the device, without any of
//! Signal's code: `spec/signal-backup.md` states every rule read here and
//! where in Signal's source it comes from.
//!
//! ```text
//! SignalBackups/
//!     files/<first two hex digits>/<name>     every attachment, shared by snapshots
//!     signal-backup-<yyyy-MM-dd-HH-mm-ss>/    one snapshot, its time in UTC
//!         metadata    format version and the backup id, encrypted
//!         main        the backup: length-prefixed frames, gzip, AES-256-CBC, HMAC-SHA-256
//!         files       the attachment names this snapshot uses
//! ```
//!
//! [`BackupKey`] comes from the recovery key Signal shows. [`Folder::locate`]
//! finds the folder in a [`Source`] (a [`PathSource`] or one the app
//! implements), [`Folder::snapshots`] lists the snapshots and
//! [`Folder::open`] opens one: it decrypts the backup id from `metadata`,
//! derives `main`'s keys from it, opens `main` once and checks its MAC over
//! the whole file before reading a byte of its content; a snapshot Signal is
//! still writing opens as [`Opened::NotReady`], or as
//! [`Readiness::MediaPending`] while only its attachments are missing.
//! [`Folder::newest`] picks by the authenticated `backupTimeMs`.
//! [`Snapshot::frames`] yields the frames as encoded, one at a time and as
//! often as asked, each pass checked against the same MAC; decoding them is
//! not this crate's business. [`Folder::attachment`] reads
//! an attachment's file, its MAC checked before and its padding and content
//! hash at its end.
//!
//! Memory stays bounded by one frame and a few buffers, whatever the size of
//! the folder. Errors name the rule that failed, never what was read.

mod attachment;
mod error;
mod folder;
mod keys;
mod source;
mod stream;
mod wire;

#[cfg(feature = "writer")]
pub mod write;

pub use attachment::Attachment;
pub use error::{Error, Part};
pub use folder::{
    FORWARD_SECRECY_MAGIC, Folder, Frames, Limits, METADATA_VERSION, Manifest, Opened, ROOT,
    Readiness, SNAPSHOT_PREFIX, Snapshot, SnapshotEntry, WRITING_SUFFIX, snapshot_time_ms,
};
pub use keys::{BackupKey, local_media_name};
pub use source::{Entry, PathSource, Source, SourceFile};
