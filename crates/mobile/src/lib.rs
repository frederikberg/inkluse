//! The binding surface the phone apps link, generated into Swift and Kotlin by
//! UniFFI. It holds no logic of its own: keys, setup, owner acts and import
//! runs are the other crates', and this crate passes them through.
//!
//! Conventions every call follows:
//! - Every call blocks; the apps call from a worker, never from the UI thread.
//! - Keys cross as arguments per call and are zeroised on return. Nothing reads
//!   the environment or global state.
//! - Times are `SystemTime` (Swift `Date`, Kotlin `java.time.Instant`); counts
//!   and sizes are `u64`.
//! - Error texts name the rule that failed, never content.
//! - Every default comes from `config/import.json5`, compiled into the
//!   library.
//! - HTTP is the client library's: ureq over rustls with the aws-lc-rs
//!   provider (hybrid post-quantum key exchange first) and the bundled web
//!   roots, the same on every platform.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod callbacks;
mod keys;
mod owner;
mod run;

pub use callbacks::{RunListener, Source, SourceEntry, SourceError, TokenProvider, path_source};
pub use keys::{
    ArchiveKeyInfo, DeviceKeys, new_archive_key, new_device, parse_archive_key, same_archive_key,
    signal_backup_key,
};
pub use owner::{
    ArchiveDevice, ArchiveState, ArchiveSummary, EnrolRequest, Enrolled, OtherDevice,
    OtherDeviceAction, enrol, issue_read_key, look, my_archives, retire, rotate,
};
pub use run::{
    ArchiveFull, ArchiveRoom, Breaker, ClockLevel, FirstLook, Importer, LocalStatus, NotifyTimes,
    RunKeys, RunMode, RunOutcome, RunPhase, RunReason, RunReport, RunResult, SourceStale, Waiting,
};

uniffi::setup_scaffolding!();

/// The import's configuration, the one source of every default.
const SETTINGS: &str = include_str!("../../../config/import.json5");

fn config() -> Result<inkluse_import::Config, MobileError> {
    inkluse_import::Config::parse(SETTINGS).map_err(|e| MobileError::Internal {
        detail: e.to_string(),
    })
}

/// Milliseconds since the epoch as a time; none before the epoch.
fn time(ms: i64) -> Option<SystemTime> {
    u64::try_from(ms)
        .ok()
        .map(|ms| UNIX_EPOCH + Duration::from_millis(ms))
}

/// A time as milliseconds since the epoch, 0 before it.
fn millis(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// `url` if the library may talk to it: `https://` anywhere, plain
/// `http://` only to this device itself, where no network carries it.
fn vault_url(url: &str) -> Result<&str, MobileError> {
    let refused = |detail: &str| MobileError::InvalidAddress {
        detail: detail.to_owned(),
    };
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Ok(url);
    }
    let Some(rest) = lower.strip_prefix("http://") else {
        return Err(refused("the address does not start with https://"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host = match host_port.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => host_port.split(':').next().unwrap_or_default(),
    };
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if loopback {
        Ok(url)
    } else {
        Err(refused(
            "plain http:// is refused except to this device itself; use https://",
        ))
    }
}

/// Why a call failed. Failures of an import run that a person can act on are
/// not errors but a [`RunOutcome`] with a [`RunReason`]; an error is a call
/// that could not be made at all.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MobileError {
    /// An archive key or read key is not in the right shape or fails its
    /// check value.
    #[error("invalid key: {detail}")]
    InvalidKey { detail: String },
    /// A vault address the library does not talk to: anything but `https://`,
    /// or `http://` to a host other than this device's own (`localhost`, a
    /// loopback address).
    #[error("invalid address: {detail}")]
    InvalidAddress { detail: String },
    /// Signal's recovery key is not in the right shape.
    #[error("invalid recovery key: {detail}")]
    InvalidRecoveryKey { detail: String },
    /// The vault refused the sign-in even after a fresh token, or the app has
    /// none. Thrown by the app's [`TokenProvider`] when it is signed out.
    #[error("signed out")]
    SignedOut,
    /// The vault or the identity provider could not be reached, or the vault
    /// answered with a server error without the contract's error body.
    #[error("unavailable: {detail}")]
    Unavailable { detail: String },
    /// The vault refused the act (a server error with the contract's body
    /// included, as a full archive's 507), or answered something that does
    /// not verify.
    #[error("refused: {detail}")]
    Refused { detail: String },
    /// Another device started a new key generation; the archive key is needed
    /// to continue.
    #[error("a new key generation was started on another device")]
    RotatedElsewhere,
    /// The state directory cannot be read or written, or holds the state of
    /// another archive.
    #[error("storage: {detail}")]
    Storage { detail: String },
    /// A run of this importer is in progress.
    #[error("a run is in progress")]
    Busy,
    /// A defect: invalid bundled settings, or an app callback that failed with
    /// something other than this error.
    #[error("internal: {detail}")]
    Internal { detail: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for MobileError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        MobileError::Internal { detail: e.reason }
    }
}

impl From<inkluse_client::Error> for MobileError {
    fn from(e: inkluse_client::Error) -> Self {
        use inkluse_client::Error as E;
        let detail = e.to_string();
        match e {
            E::NotSignedIn(_) => MobileError::SignedOut,
            // A server error with the contract's body is a refusal; one
            // without it reaches the library as Transport.
            E::Transport(_) => MobileError::Unavailable { detail },
            E::NoKeyForGeneration { .. } => MobileError::RotatedElsewhere,
            // The path of a file in the state directory is the app's, not
            // content, but only the kind is needed.
            E::Io { source, .. } => MobileError::Storage {
                detail: source.kind().to_string(),
            },
            E::Vault { .. }
            | E::Protocol(_)
            | E::Format(_)
            | E::ForeignHead(_)
            | E::WriterStopped(_)
            | E::Alarm(_) => MobileError::Refused { detail },
            E::Cancelled | E::Consumer(_) | E::Unsupported(_) => MobileError::Internal { detail },
        }
    }
}

impl From<inkluse_import::Error> for MobileError {
    fn from(e: inkluse_import::Error) -> Self {
        use inkluse_import::Error as E;
        match e {
            E::Settings(detail) => MobileError::Internal { detail },
            E::InvalidKey(detail) => MobileError::InvalidKey { detail },
            E::Storage(detail) => MobileError::Storage { detail },
            E::Store(e) => e.into(),
            E::Busy => MobileError::Busy,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_archive_is_a_refusal_and_a_server_error_without_a_body_unavailable() {
        let full = inkluse_client::Error::Vault {
            status: 507,
            code: "quota_exceeded".into(),
            detail: None,
        };
        assert!(matches!(
            MobileError::from(full),
            MobileError::Refused { .. }
        ));
        let bare = inkluse_client::Error::Transport("the vault answered 500".into());
        assert!(matches!(
            MobileError::from(bare),
            MobileError::Unavailable { .. }
        ));
    }

    #[test]
    fn plain_http_reaches_only_this_device() {
        for ok in [
            "https://inkluse.example.org",
            "HTTPS://inkluse.example.org/x",
            "http://localhost:8080",
            "http://127.0.0.1:1234/api",
            "http://[::1]:8000",
        ] {
            assert!(vault_url(ok).is_ok(), "{ok}");
        }
        for refused in [
            "http://inkluse.example.org",
            "http://10.0.2.2:8000",
            "http://127.0.0.1.example.org",
            "http://localhost.example.org",
            "http://user@inkluse.example.org",
            "http://localhost@inkluse.example.org",
            "ftp://localhost",
            "inkluse.example.org",
        ] {
            assert!(
                matches!(vault_url(refused), Err(MobileError::InvalidAddress { .. })),
                "{refused}"
            );
        }
    }
}
