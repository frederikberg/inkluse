//! The import's settings. `config/import.json5` documents every value and
//! is their one source; nothing has a default here.

use std::time::{Duration, Instant};

use inkluse_client::clocks::Thresholds;
use inkluse_client::store::http::IoTimeouts;
use inkluse_signal_backup::Limits;
use serde::Deserialize;

use crate::Error;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub frame_bytes: u64,
    pub decompressed_bytes: u64,
    pub batch_bytes: usize,
    pub sync_page_size: u32,
    pub breaker_percent: u64,
    pub breaker_sample: u64,
    pub refused_percent: u64,
    pub budget_stalls: u32,
    pub seal_reserve_seconds: u64,
    pub request_timeout_seconds: u64,
    pub budget_connect_seconds: u64,
    pub budget_send_seconds: u64,
    pub budget_receive_seconds: u64,
    pub warning_hours: i64,
    pub alarm_hours: i64,
    pub seal_warning_hours: i64,
    pub seal_alarm_hours: i64,
    pub seal_every_hours: i64,
    pub skew_minutes: i64,
    pub notify_repeat_hours: i64,
    pub setup_reminder_hours: i64,
    pub cancel_hold_seconds: u64,
    pub keep_progress_seconds: u64,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, Error> {
        serde_json5::from_str(text).map_err(|e| Error::Settings(e.to_string()))
    }

    pub fn limits(&self) -> Limits {
        Limits {
            frame_bytes: self.frame_bytes,
            decompressed_bytes: self.decompressed_bytes,
        }
    }

    pub fn thresholds(&self) -> Thresholds {
        Thresholds {
            warning_ms: self.warning_hours * 3_600_000,
            alarm_ms: self.alarm_hours * 3_600_000,
            seal_warning_ms: self.seal_warning_hours * 3_600_000,
            seal_alarm_ms: self.seal_alarm_hours * 3_600_000,
            skew_ms: self.skew_minutes * 60_000,
        }
    }

    /// How old the newest seal may get before a finished run closes with a
    /// seal even with nothing unsealed.
    pub fn seal_every(&self) -> i64 {
        self.seal_every_hours * 3_600_000
    }

    /// How often a notification that stands is due again.
    pub fn notify_repeat(&self) -> i64 {
        self.notify_repeat_hours * 3_600_000
    }

    /// How long after the newest setup step a setup left unfinished is
    /// reminded of.
    pub fn setup_reminder(&self) -> i64 {
        self.setup_reminder_hours * 3_600_000
    }

    /// How often a run that goes on writes how far it got.
    pub fn keep_progress(&self) -> Duration {
        Duration::from_secs(self.keep_progress_seconds)
    }

    pub fn seal_reserve(&self) -> Duration {
        Duration::from_secs(self.seal_reserve_seconds)
    }

    /// What one request may take when the run has no budget.
    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_seconds)
    }

    /// What connecting, sending and receiving may take while a run has a
    /// budget, and the time at which the run's budget ends.
    pub fn budget_io(&self, deadline: Instant) -> IoTimeouts {
        IoTimeouts {
            connect: Duration::from_secs(self.budget_connect_seconds),
            send: Duration::from_secs(self.budget_send_seconds),
            receive: Duration::from_secs(self.budget_receive_seconds),
            deadline: Some(deadline),
        }
    }
}
