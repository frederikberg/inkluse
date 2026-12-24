//! The one error type of this crate.

use crate::store::StoredHead;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The vault wants a sign-in: no token, a refused token, or an answer
    /// that is not the API (a sign-in gate's redirect or login page).
    #[error("not signed in to the vault: {0}")]
    NotSignedIn(String),
    /// The vault refused the request with a status and a stable code.
    #[error("vault answered {status} {code}{}", detail.as_deref().map(|d| format!(": {d}")).unwrap_or_default())]
    Vault {
        status: u16,
        code: String,
        detail: Option<String>,
    },
    /// The store answered something the contract does not allow.
    #[error("the store broke the contract: {0}")]
    Protocol(String),
    /// No answer, or the connection broke; retrying the same request is safe.
    #[error("vault unreachable: {0}")]
    Transport(String),
    #[error("I/O on {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// Bytes refused by a format rule.
    #[error(transparent)]
    Format(#[from] inkluse_core::Error),
    /// The vault holds other bytes at the writer's position (§10.1): stop and
    /// alarm, never write past it.
    #[error("the vault holds other bytes at this device's position (stored head {0:?})")]
    ForeignHead(Box<StoredHead>),
    /// The writer must not write: revoked, or no directory seen.
    #[error("writer stopped: {0}")]
    WriterStopped(String),
    /// The read key holds no key of the archive's active generation: the
    /// archive got a new key elsewhere, and a read key issued since is needed.
    #[error(
        "this read key cannot read the archive's current generation {generation}: a newer read key is needed"
    )]
    NoKeyForGeneration { generation: u32 },
    /// The run was cancelled; what was written is in the outbox.
    #[error("cancelled")]
    Cancelled,
    /// A verification finding that stops a reader (rollback, fork, withheld
    /// directory); every finding is also in the report.
    #[error("verification stopped: {0}")]
    Alarm(String),
    /// The consumer refused what it was handed; nothing after it was applied.
    #[error("consumer: {0}")]
    Consumer(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("{0}")]
    Unsupported(String),
}

impl Error {
    pub(crate) fn io(path: impl AsRef<std::path::Path>, source: std::io::Error) -> Self {
        Error::Io {
            path: path.as_ref().display().to_string(),
            source,
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
