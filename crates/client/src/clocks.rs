//! The three clocks of spec/format.md §6.3, and whether a device writes on
//! behind a rotation, as every surface of this crate reports them (sync
//! report, keyless status, owner acts). The verdict is core's judge
//! ([`inkluse_core::health::judge`]); the thresholds come from the caller's
//! configuration.

use std::collections::BTreeMap;

use inkluse_core::directory::DeviceEntry;
use inkluse_core::health::{self, DeviceState, NewestCheckpoint};
use inkluse_core::proto::ImportResult;
use serde::{Deserialize, Serialize};

pub use inkluse_core::health::Thresholds;

/// What the newest verified records of a device say, in chain order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceClock {
    /// The newest seal whose three signatures verified.
    pub newest_seal_wall_ms: Option<i64>,
    /// The newest checkpoint's fields.
    pub checkpoint_wall_ms: Option<i64>,
    #[serde(default)]
    pub checkpoint_generation: Option<u32>,
    pub source_as_of_ms: i64,
    pub last_import: i32,
    /// The newest checkpoint is a seal: everything through it is class full.
    pub newest_is_seal: bool,
}

/// Class of a device's newest records (§6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SealClass {
    /// Under a mark only.
    Ed25519,
    /// Under a seal.
    Full,
}

/// The class records under a checkpoint get: full only under a seal whose
/// three signatures were checked. Every surface that reports a class derives
/// it here, from the check level it asked for.
pub fn class_of(under_seal: bool, check: inkluse_core::stream::SignatureCheck) -> SealClass {
    if under_seal && check == inkluse_core::stream::SignatureCheck::Full {
        SealClass::Full
    } else {
        SealClass::Ed25519
    }
}

/// One clock against the thresholds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Fresh,
    Warning,
    Alarm,
}

impl From<health::Level> for Level {
    fn from(l: health::Level) -> Self {
        match l {
            health::Level::Fresh => Level::Fresh,
            health::Level::Warning => Level::Warning,
            health::Level::Alarm => Level::Alarm,
        }
    }
}

/// The judge's answer for one device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Health {
    /// Revoked, or not watched.
    NotJudged,
    /// The newest checkpoint's wall time lies ahead of the judge's clock
    /// beyond the skew.
    Unverified,
    Judged {
        /// The phone clock: the newest checkpoint's wall time.
        device: Level,
        /// The source clock: the newest backup of the source archived.
        source: Level,
        /// The seal clock: the newest seal whose three signatures verified.
        seal: Level,
        /// The last run's result is `FAILED`.
        failed: bool,
        /// The device writes on in a generation the device list retired: a
        /// read key from before that rotation reads what it writes.
        behind_rotation: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Verdict {
    pub health: Health,
    pub class: SealClass,
}

impl Verdict {
    /// Whether anything here needs a person's attention.
    pub fn is_ok(&self) -> bool {
        match self.health {
            Health::NotJudged => true,
            Health::Unverified => false,
            Health::Judged {
                device,
                source,
                seal,
                failed,
                behind_rotation,
            } => {
                device == Level::Fresh
                    && source == Level::Fresh
                    && seal == Level::Fresh
                    && !failed
                    && !behind_rotation
            }
        }
    }
}

/// Judges one device by its directory entry and its clock; `retired` is
/// when the judge's directory chain first retired each generation
/// ([`inkluse_core::directory::note_retirements`]).
pub fn judge(
    c: &DeviceClock,
    entry: &DeviceEntry,
    retired: &BTreeMap<u32, i64>,
    t: &Thresholds,
    now_ms: i64,
) -> Verdict {
    let generation = c.checkpoint_generation;
    let state = DeviceState {
        watched: entry.watched,
        revoked: entry.revoked.is_some(),
        enrolled_at_ms: entry.enrolled_at_ms,
        newest_seal_ms: c.newest_seal_wall_ms,
        generation_retired_at_ms: generation.and_then(|g| retired.get(&g).copied()),
        newest: c.checkpoint_wall_ms.map(|wall| NewestCheckpoint {
            generation: generation.unwrap_or(0),
            wall_time_ms: wall,
            source_as_of_ms: c.source_as_of_ms,
            last_import: ImportResult::try_from(c.last_import).unwrap_or(ImportResult::None),
        }),
    };
    let health = match health::judge(&state, t, now_ms) {
        health::Health::NotJudged => Health::NotJudged,
        health::Health::Unverified => Health::Unverified,
        health::Health::Judged {
            device,
            source,
            seal,
            failed,
            behind_rotation,
        } => Health::Judged {
            device: device.into(),
            source: source.into(),
            seal: seal.into(),
            failed,
            behind_rotation,
        },
    };
    Verdict {
        health,
        class: if c.newest_is_seal {
            SealClass::Full
        } else {
            SealClass::Ed25519
        },
    }
}
