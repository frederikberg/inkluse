//! What the app implements, and the built-in folder source.

use std::fs::File;
use std::io;
use std::os::fd::{FromRawFd, IntoRawFd};
use std::sync::Arc;

use inkluse_signal_backup::SourceFile;

use crate::MobileError;
use crate::run::RunPhase;

/// The app's sign-in. The app owns OIDC and the refresh; the library asks for
/// a token before each vault request.
#[uniffi::export(with_foreign)]
pub trait TokenProvider: Send + Sync {
    /// A current access token. `force_refresh` is set after the vault refused
    /// the previous one. Fails with [`MobileError::SignedOut`] when there is
    /// no sign-in, [`MobileError::Unavailable`] when the identity provider
    /// cannot be reached.
    fn token(&self, force_refresh: bool) -> Result<String, MobileError>;

    /// The name the vault lists this sign-in under, sent with every request:
    /// the device's model name, never the name a person gave the phone.
    fn device_name(&self) -> String;
}

/// Progress of a run, called on the run's thread.
#[uniffi::export(with_foreign)]
pub trait RunListener: Send + Sync {
    /// `done` of `total` steps of `phase`, and of the bytes this run uploads,
    /// `bytes_sent` of `bytes_total`.
    fn progress(&self, phase: RunPhase, done: u64, total: u64, bytes_sent: u64, bytes_total: u64);
}

/// The folder Signal writes its backup into, read-only. Paths are relative to
/// that folder, `/`-separated, the empty path being the folder itself. Android
/// implements it over a document tree; [`path_source`] is the built-in one for
/// a plain directory.
#[uniffi::export(with_foreign)]
pub trait Source: Send + Sync {
    /// The entries of folder `dir`.
    fn list(&self, dir: String) -> Result<Vec<SourceEntry>, SourceError>;

    /// File `path`, opened read-only, as a detached file descriptor. The
    /// library adopts it and closes it; the descriptor stays on the file it
    /// opened even when the name is given to another file meanwhile.
    fn open_fd(&self, path: String) -> Result<i32, SourceError>;
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SourceEntry {
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
}

/// Why a source could not answer. Only the kind crosses: no path, document
/// address or system message, so nothing about the device reaches a report.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SourceError {
    /// The file or folder is not there (any more).
    #[error("not found")]
    NotFound,
    /// Access was refused for now, as for a file that cannot be read while
    /// the phone is locked.
    #[error("access denied")]
    AccessDenied,
    /// The permission to read the folder was withdrawn (on Android, the
    /// persisted permission to the document tree is gone): the run ends with
    /// [`crate::RunReason::FolderAccessLost`].
    #[error("access withdrawn")]
    AccessWithdrawn,
    /// Any other failure.
    #[error("input or output failed")]
    Io,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for SourceError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        SourceError::Io
    }
}

impl From<io::Error> for SourceError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::NotFound => SourceError::NotFound,
            io::ErrorKind::PermissionDenied => SourceError::AccessDenied,
            _ => SourceError::Io,
        }
    }
}

/// The reader's own folder source, handing out descriptors.
struct PathSource(inkluse_signal_backup::PathSource);

impl Source for PathSource {
    fn list(&self, dir: String) -> Result<Vec<SourceEntry>, SourceError> {
        use inkluse_signal_backup::Source as _;
        Ok(self
            .0
            .list(&dir)?
            .into_iter()
            .map(|e| SourceEntry {
                name: e.name,
                size: e.size,
                is_dir: e.is_dir,
            })
            .collect())
    }

    fn open_fd(&self, path: String) -> Result<i32, SourceError> {
        Ok(self.0.file(&path)?.into_raw_fd())
    }
}

/// A plain directory as a source: iOS, and Linux for tests.
#[uniffi::export]
pub fn path_source(root: String) -> Arc<dyn Source> {
    Arc::new(PathSource(inkluse_signal_backup::PathSource::new(root)))
}

/// The app's source as the import reads it: a listing, and files read
/// through the descriptors the app hands over.
pub(crate) struct AppSource(pub Arc<dyn Source>);

fn io_error(e: SourceError) -> io::Error {
    io::Error::from(match e {
        SourceError::NotFound => io::ErrorKind::NotFound,
        SourceError::AccessDenied => io::ErrorKind::PermissionDenied,
        SourceError::AccessWithdrawn => return inkluse_import::AccessWithdrawn::error(),
        SourceError::Io => io::ErrorKind::Other,
    })
}

impl inkluse_signal_backup::Source for AppSource {
    fn list(&self, dir: &str) -> io::Result<Vec<inkluse_signal_backup::Entry>> {
        Ok(self
            .0
            .list(dir.to_owned())
            .map_err(io_error)?
            .into_iter()
            .map(|e| inkluse_signal_backup::Entry {
                name: e.name,
                size: e.size,
                is_dir: e.is_dir,
            })
            .collect())
    }

    fn open(&self, path: &str) -> io::Result<Box<dyn SourceFile>> {
        let fd = self.0.open_fd(path.to_owned()).map_err(io_error)?;
        if fd < 0 {
            return Err(io::Error::other("the source handed over no descriptor"));
        }
        // SAFETY: the descriptor is detached: the app handed its ownership
        // over with it and does not use or close it again, so it is open and
        // owned by nothing else. `File` closes it when dropped.
        #[allow(unsafe_code)]
        let file = unsafe { File::from_raw_fd(fd) };
        Ok(Box::new(file))
    }
}

/// The app's sign-in as the client library asks it: a token before each
/// request, a refreshed one after a refusal, and the device's name.
pub(crate) struct AppTokens(Arc<dyn TokenProvider>);

impl AppTokens {
    pub fn new(app: &Arc<dyn TokenProvider>) -> Self {
        AppTokens(app.clone())
    }

    fn ask(&self, force_refresh: bool) -> inkluse_client::Result<String> {
        use inkluse_client::Error;
        self.0.token(force_refresh).map_err(|e| match e {
            MobileError::SignedOut => Error::NotSignedIn("the app has no sign-in".into()),
            MobileError::Unavailable { detail } => Error::Transport(detail),
            other => Error::Unsupported(format!("the app's sign-in failed: {other}")),
        })
    }
}

impl inkluse_client::store::http::TokenProvider for AppTokens {
    fn token(&self) -> inkluse_client::Result<String> {
        self.ask(false)
    }

    fn token_refreshed(&self) -> inkluse_client::Result<String> {
        self.ask(true)
    }

    fn device_name(&self) -> Option<String> {
        Some(self.0.device_name()).filter(|n| !n.is_empty())
    }
}
