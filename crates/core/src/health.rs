//! The judge rule (spec/format.md §6.3): a device's two clocks against the
//! judge's configured thresholds.

use crate::proto::ImportResult;

/// The judge's configuration. The format names reference values (48 and
/// 72 hours); the configuration sets them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thresholds {
    pub warning_ms: i64,
    pub alarm_ms: i64,
    /// A newest checkpoint further ahead of the judge's clock than this
    /// makes the device unverified.
    pub skew_ms: i64,
}

/// The fields of a device's newest checkpoint the judge reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewestCheckpoint {
    pub wall_time_ms: i64,
    pub source_as_of_ms: i64,
    pub last_import: ImportResult,
}

/// What the judge reads of one device: its directory entry and its newest
/// checkpoint in chain order, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceState {
    pub watched: bool,
    pub revoked: bool,
    pub enrolled_at_ms: i64,
    pub newest: Option<NewestCheckpoint>,
}

/// One clock's age against the thresholds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Fresh,
    Warning,
    Alarm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    /// Revoked, or not watched.
    NotJudged,
    /// The newest checkpoint's wall time lies ahead of the judge's clock
    /// beyond the skew.
    Unverified,
    Judged {
        device: Level,
        source: Level,
        /// The newest checkpoint's `last_import` is `FAILED`.
        failed: bool,
    },
}

impl Thresholds {
    /// The level of a clock read at `now_ms`.
    pub fn level(&self, clock_ms: i64, now_ms: i64) -> Level {
        let age = now_ms.saturating_sub(clock_ms);
        if age > self.alarm_ms {
            Level::Alarm
        } else if age > self.warning_ms {
            Level::Warning
        } else {
            Level::Fresh
        }
    }
}

/// Judges one device at the judge's time `now_ms`.
pub fn judge(d: &DeviceState, t: &Thresholds, now_ms: i64) -> Health {
    if d.revoked || !d.watched {
        return Health::NotJudged;
    }
    if d.newest
        .is_some_and(|c| c.wall_time_ms > now_ms.saturating_add(t.skew_ms))
    {
        return Health::Unverified;
    }
    let device_clock = d.newest.map_or(d.enrolled_at_ms, |c| c.wall_time_ms);
    let source_clock = match d.newest {
        Some(c) if c.source_as_of_ms != 0 => c.source_as_of_ms,
        _ => d.enrolled_at_ms,
    };
    Health::Judged {
        device: t.level(device_clock, now_ms),
        source: t.level(source_clock, now_ms),
        failed: d
            .newest
            .is_some_and(|c| c.last_import == ImportResult::Failed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: i64 = 3600 * 1000;
    const T: Thresholds = Thresholds {
        warning_ms: 48 * H,
        alarm_ms: 72 * H,
        skew_ms: 5 * 60 * 1000,
    };

    fn device(newest: Option<NewestCheckpoint>) -> DeviceState {
        DeviceState {
            watched: true,
            revoked: false,
            enrolled_at_ms: 0,
            newest,
        }
    }

    #[test]
    fn levels_change_just_past_each_threshold() {
        assert_eq!(T.level(0, 48 * H), Level::Fresh);
        assert_eq!(T.level(0, 48 * H + 1), Level::Warning);
        assert_eq!(T.level(0, 72 * H), Level::Warning);
        assert_eq!(T.level(0, 72 * H + 1), Level::Alarm);
    }

    #[test]
    fn unwatched_and_revoked_devices_are_not_judged() {
        let old = device(None);
        let now = 1000 * H;
        assert!(matches!(judge(&old, &T, now), Health::Judged { .. }));
        let unwatched = DeviceState {
            watched: false,
            ..old
        };
        assert_eq!(judge(&unwatched, &T, now), Health::NotJudged);
        let revoked = DeviceState {
            revoked: true,
            ..old
        };
        assert_eq!(judge(&revoked, &T, now), Health::NotJudged);
    }

    #[test]
    fn clocks_fall_back_to_the_enrolment_time() {
        let c = NewestCheckpoint {
            wall_time_ms: 100 * H,
            source_as_of_ms: 0,
            last_import: ImportResult::Failed,
        };
        assert_eq!(
            judge(&device(Some(c)), &T, 101 * H),
            Health::Judged {
                device: Level::Fresh,
                source: Level::Alarm,
                failed: true
            }
        );
        assert_eq!(
            judge(&device(Some(c)), &T, 100 * H - 10 * 60 * 1000),
            Health::Unverified
        );
    }
}
