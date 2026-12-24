//! Keeping keys out of swap: `inkluse` locks its memory when the system's
//! limit leaves room for everything a command may still allocate, and says
//! so to a person at a terminal when a command reads a key without it.
//!
//! Locking is best effort and never fails a command. Memory locked this way
//! counts against the user's limit for every later allocation, and a command
//! that outgrows the limit would stop at the failed allocation, so the lock
//! is taken only where the limit is unlimited or leaves [`HEADROOM`] beyond
//! the address space the process starts with.

use std::io::IsTerminal;
use std::sync::OnceLock;

use rustix::mm::{MlockAllFlags, mlockall};
use rustix::process::{Resource, getrlimit, setrlimit};

/// What a command may still map after the lock: a file of `limits.media_bytes`
/// (1 GiB by default) is held whole, sealed and opened.
const HEADROOM: u64 = 4 << 30;

/// Why the memory is not locked; unset when it is.
static REFUSED: OnceLock<String> = OnceLock::new();

/// Locks the memory of this process now and everything it maps later.
pub fn lock() {
    if let Err(why) = try_lock() {
        let _ = REFUSED.set(why);
    }
}

/// The address space of this process in bytes, from `/proc/self/status`.
fn address_space() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("VmSize:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse::<u64>()
        .ok()
        .map(|kb| kb * 1024)
}

fn try_lock() -> Result<(), String> {
    let mut limit = getrlimit(Resource::Memlock);
    if limit.current != limit.maximum {
        // The soft limit may be raised to the hard one without privilege.
        limit.current = limit.maximum;
        let _ = setrlimit(Resource::Memlock, limit);
        limit = getrlimit(Resource::Memlock);
    }
    if let Some(bytes) = limit.current {
        let used = address_space().ok_or("the process size is unknown")?;
        if bytes < used.saturating_add(HEADROOM) {
            return Err(format!(
                "this user may lock {} MiB (ulimit -l)",
                bytes >> 20
            ));
        }
    }
    mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE).map_err(|e| e.to_string())
}

/// Says once, on standard error, that keys read now can reach swap, when
/// the memory is not locked and standard error is a terminal: a script reads
/// a command's standard error for its one line of failure, and keeps it.
pub fn note_if_unlocked() {
    static SAID: OnceLock<()> = OnceLock::new();
    if let Some(why) = REFUSED.get().filter(|_| std::io::stderr().is_terminal()) {
        SAID.get_or_init(|| {
            eprintln!(
                "inkluse: memory is not locked ({why}): a key held now can reach swap unless swap \
                 is encrypted or off"
            );
        });
    }
}
