//! Why a command stopped, and the exit code that says it.

use std::fmt;

use inkluse_client::status::Outcome;
use serde::Serialize;

/// Exit codes, one per outcome a caller acts on differently. `inkluse
/// --help` lists them from [`Code::help`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    Ok = 0,
    /// The command could not do its work: I/O, a vault unreachable, a
    /// refusal it could not get past.
    Error = 1,
    /// The command line or the configuration is wrong.
    Usage = 2,
    /// A clock of a watched device is past the warning threshold.
    Warning = 3,
    /// A clock of a watched device is past the alarm threshold.
    Stale = 4,
    /// A watched device's last run failed.
    Failed = 5,
    /// Something did not verify, or a signed time lies in the future.
    Unverified = 6,
    /// The device list or a stream went backwards against what this
    /// computer verified before, or a file it listed is gone.
    Rollback = 7,
    /// The vault wants a sign-in.
    NotSignedIn = 8,
    /// The read key command failed: the key is locked.
    Locked = 9,
    /// This computer has not been given a read key yet.
    NotConfigured = 10,
    /// The read key cannot read the archive's current generation.
    OldReadKey = 11,
    /// A watched device writes on in a key generation the device list
    /// retired: a read key from before that rotation reads what it writes.
    BehindRotation = 12,
}

impl Code {
    const ALL: [Code; 13] = [
        Code::Ok,
        Code::Error,
        Code::Usage,
        Code::Warning,
        Code::Stale,
        Code::Failed,
        Code::Unverified,
        Code::Rollback,
        Code::NotSignedIn,
        Code::Locked,
        Code::NotConfigured,
        Code::OldReadKey,
        Code::BehindRotation,
    ];

    pub fn help() -> String {
        Code::ALL
            .iter()
            .map(|c| {
                let what = match c {
                    Code::Ok => "ok",
                    Code::Error => "error",
                    Code::Usage => "usage or configuration",
                    Code::Warning => "a clock is past its warning",
                    Code::Stale => "a clock is past its alarm",
                    Code::Failed => "a device's last run failed",
                    Code::Unverified => "something did not verify",
                    Code::Rollback => "the vault serves less than this computer verified",
                    Code::NotSignedIn => "not signed in",
                    Code::Locked => "the read key is locked",
                    Code::NotConfigured => "not configured",
                    Code::OldReadKey => "a newer read key is needed",
                    Code::BehindRotation => "a device writes on under a retired key generation",
                };
                format!("{} {what}", *c as u8)
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl From<Outcome> for Code {
    fn from(o: Outcome) -> Self {
        match o {
            Outcome::Ok => Code::Ok,
            Outcome::Warning => Code::Warning,
            Outcome::Stale => Code::Stale,
            Outcome::Failed => Code::Failed,
            Outcome::BehindRotation => Code::BehindRotation,
            Outcome::Unverified => Code::Unverified,
            Outcome::Rollback => Code::Rollback,
        }
    }
}

/// The line a keyless command prints on a computer that was never given a
/// read key.
pub const NOT_CONFIGURED: &str = "not configured: run `inkluse sync` once with the read key";

#[derive(Debug)]
pub struct Fail {
    pub code: Code,
    pub message: String,
}

pub type Result<T, E = Fail> = std::result::Result<T, E>;

impl Fail {
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Fail {
            code,
            message: message.into(),
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Fail::new(Code::Usage, message)
    }

    pub fn error(message: impl Into<String>) -> Self {
        Fail::new(Code::Error, message)
    }

    pub fn io(what: impl fmt::Display, e: std::io::Error) -> Self {
        Fail::error(format!("{what}: {e}"))
    }

    /// The same failure, its message after `prefix`.
    pub fn with_prefix(self, prefix: &str) -> Self {
        Fail::new(self.code, format!("{prefix}: {}", self.message))
    }

    pub fn old_read_key() -> Self {
        Fail::new(
            Code::OldReadKey,
            "this read key cannot read the archive's current generation; copy the new one from the phone app",
        )
    }

    pub fn not_configured() -> Self {
        Fail::new(Code::NotConfigured, NOT_CONFIGURED)
    }
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<inkluse_client::Error> for Fail {
    fn from(e: inkluse_client::Error) -> Self {
        use inkluse_client::Error as E;
        match e {
            E::NotSignedIn(why) => Fail::new(
                Code::NotSignedIn,
                format!(
                    "not signed in to the vault: {why}; run `inkluse login`, or set token_from for unattended use"
                ),
            ),
            E::Alarm(why) => Fail::new(Code::Unverified, format!("verification stopped: {why}")),
            E::NoKeyForGeneration { .. } => Fail::old_read_key(),
            E::Consumer(inner) => match inner.downcast::<inkluse_replica::Error>() {
                Ok(r) => Fail::from(*r),
                Err(other) => Fail::error(other.to_string()),
            },
            other => Fail::error(other.to_string()),
        }
    }
}

impl From<inkluse_replica::Error> for Fail {
    fn from(e: inkluse_replica::Error) -> Self {
        use inkluse_replica::Error as E;
        match e {
            E::Refused(_) | E::Invalid(_) | E::TimedOut => Fail::usage(e.to_string()),
            E::WrongKey => Fail::error(
                "no key of the read key opens the local copy: it is another archive's copy, or the read key is another archive's",
            ),
            other => Fail::error(other.to_string()),
        }
    }
}

impl From<inkluse_core::Error> for Fail {
    fn from(e: inkluse_core::Error) -> Self {
        Fail::error(e.to_string())
    }
}
