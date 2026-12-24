//! The judge rule (spec/format.md §6.3): a device's three clocks against the
//! judge's configured thresholds, and whether it still writes under a key
//! generation the device list retired.

use crate::proto::ImportResult;

/// The judge's configuration. The format names reference values (48 and
/// 72 hours for the device and source clocks, 10 and 14 days for the seal
/// clock); the configuration sets them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thresholds {
    pub warning_ms: i64,
    pub alarm_ms: i64,
    pub seal_warning_ms: i64,
    pub seal_alarm_ms: i64,
    /// A newest checkpoint further ahead of the judge's clock than this
    /// makes the device unverified.
    pub skew_ms: i64,
}

/// The fields of a device's newest checkpoint the judge reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewestCheckpoint {
    pub generation: u32,
    pub wall_time_ms: i64,
    pub source_as_of_ms: i64,
    pub last_import: ImportResult,
}

/// What the judge reads of one device: its directory entry, its newest
/// checkpoint in chain order, the wall time of its newest seal whose three
/// signatures verified, and when the judge's directory chain first retired
/// the newest checkpoint's generation (`None` while that generation is
/// active).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceState {
    pub watched: bool,
    pub revoked: bool,
    pub enrolled_at_ms: i64,
    pub newest: Option<NewestCheckpoint>,
    pub newest_seal_ms: Option<i64>,
    pub generation_retired_at_ms: Option<i64>,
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
        seal: Level,
        /// The newest checkpoint's `last_import` is `FAILED`.
        failed: bool,
        /// The device keeps writing in a generation the directory retired,
        /// later than the warning threshold after the retirement: a read
        /// key from before the rotation reads what it writes.
        behind_rotation: bool,
    },
}

fn level(clock_ms: i64, now_ms: i64, warning_ms: i64, alarm_ms: i64) -> Level {
    let age = now_ms.saturating_sub(clock_ms);
    if age > alarm_ms {
        Level::Alarm
    } else if age > warning_ms {
        Level::Warning
    } else {
        Level::Fresh
    }
}

impl Thresholds {
    /// The level of a device or source clock read at `now_ms`.
    pub fn level(&self, clock_ms: i64, now_ms: i64) -> Level {
        level(clock_ms, now_ms, self.warning_ms, self.alarm_ms)
    }

    /// The level of a seal clock read at `now_ms`.
    pub fn seal_level(&self, clock_ms: i64, now_ms: i64) -> Level {
        level(clock_ms, now_ms, self.seal_warning_ms, self.seal_alarm_ms)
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
    let failed = d
        .newest
        .is_some_and(|c| c.last_import == ImportResult::Failed);
    // A writer that meets a generation it has no key for writes one FAILED
    // seal in the old one: that is the honest answer to a rotation, judged
    // as failed instead.
    let behind_rotation = !failed
        && d.newest
            .zip(d.generation_retired_at_ms)
            .is_some_and(|(c, r)| c.wall_time_ms > r.saturating_add(t.warning_ms));
    Health::Judged {
        device: t.level(device_clock, now_ms),
        source: t.level(source_clock, now_ms),
        seal: t.seal_level(d.newest_seal_ms.unwrap_or(d.enrolled_at_ms), now_ms),
        failed,
        behind_rotation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: i64 = 3600 * 1000;
    const T: Thresholds = Thresholds {
        warning_ms: 48 * H,
        alarm_ms: 72 * H,
        seal_warning_ms: 240 * H,
        seal_alarm_ms: 336 * H,
        skew_ms: 5 * 60 * 1000,
    };

    fn device(newest: Option<NewestCheckpoint>) -> DeviceState {
        DeviceState {
            watched: true,
            revoked: false,
            enrolled_at_ms: 0,
            newest,
            newest_seal_ms: None,
            generation_retired_at_ms: None,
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
            generation: 1,
            wall_time_ms: 100 * H,
            source_as_of_ms: 0,
            last_import: ImportResult::Failed,
        };
        assert_eq!(
            judge(&device(Some(c)), &T, 101 * H),
            Health::Judged {
                device: Level::Fresh,
                source: Level::Alarm,
                seal: Level::Fresh,
                failed: true,
                behind_rotation: false,
            }
        );
        assert_eq!(
            judge(&device(Some(c)), &T, 100 * H - 10 * 60 * 1000),
            Health::Unverified
        );
    }

    #[test]
    fn the_seal_clock_ages_under_fresh_marks() {
        let mark = NewestCheckpoint {
            generation: 1,
            wall_time_ms: 400 * H,
            source_as_of_ms: 400 * H,
            last_import: ImportResult::Ok,
        };
        let seal_at = |s| DeviceState {
            newest_seal_ms: Some(s),
            ..device(Some(mark))
        };
        let seal = |d: &DeviceState| match judge(d, &T, 401 * H) {
            Health::Judged { seal, device, .. } => {
                assert_eq!(device, Level::Fresh);
                seal
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(seal(&seal_at(401 * H - 240 * H)), Level::Fresh);
        assert_eq!(seal(&seal_at(401 * H - 240 * H - 1)), Level::Warning);
        assert_eq!(seal(&seal_at(401 * H - 336 * H - 1)), Level::Alarm);
        // No seal yet: the clock is the enrolment time.
        assert_eq!(seal(&device(Some(mark))), Level::Alarm);
    }

    #[test]
    fn writing_on_in_a_retired_generation_is_behind_a_rotation() {
        let at = |wall, last_import| DeviceState {
            generation_retired_at_ms: Some(100 * H),
            ..device(Some(NewestCheckpoint {
                generation: 1,
                wall_time_ms: wall,
                source_as_of_ms: wall,
                last_import,
            }))
        };
        let behind = |d: &DeviceState| {
            matches!(
                judge(d, &T, 200 * H),
                Health::Judged {
                    behind_rotation: true,
                    ..
                }
            )
        };
        assert!(!behind(&at(148 * H, ImportResult::Ok)));
        assert!(behind(&at(148 * H + 1, ImportResult::Ok)));
        // The one FAILED seal of a writer without the new key is not.
        assert!(!behind(&at(160 * H, ImportResult::Failed)));
        assert!(!behind(&DeviceState {
            generation_retired_at_ms: None,
            ..at(160 * H, ImportResult::Ok)
        }));
    }
}
