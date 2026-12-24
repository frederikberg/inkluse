//! The diagnostic a person can share when reading Signal's folder failed.
//!
//! It carries no message text, name, number, key, attachment name, path or
//! folder name of the device, by construction: folder entries are reduced to
//! the pattern their name matches, errors to the rule they name (the reader
//! and the model name rules, never content), input/output errors to their
//! kind, and frames to the name of their kind in Signal's schema.

use std::collections::BTreeMap;

use inkluse_signal_backup::{Entry, ROOT, SNAPSHOT_PREFIX, Source, snapshot_time_ms};
use serde::Serialize;

#[derive(Debug, Default, Serialize)]
pub(crate) struct Diagnostic {
    pub format: &'static str,
    /// This program and the platform it runs on, as the app names them.
    pub software: String,
    /// The phase that failed.
    pub step: &'static str,
    /// The rule that failed, as the reader or the model names it.
    pub rule: Option<String>,
    /// `BackupInfo.currentAppVersion`; empty where Signal states none.
    pub signal_version: Option<String>,
    /// Entries of the folder by the pattern of their name.
    pub folder: BTreeMap<String, u64>,
    /// File sizes in the folder, counted by power of two (`"2^20"`: at least
    /// 1 MiB, less than 2 MiB).
    pub sizes: BTreeMap<String, u64>,
    /// Frames by kind.
    pub frames: BTreeMap<String, u64>,
    /// Frames the model refused, by rule.
    pub failed: BTreeMap<String, u64>,
    /// Fields the schema does not define, removed, by path.
    pub unknown: BTreeMap<String, u64>,
}

impl Diagnostic {
    pub fn new(software: &str, step: &'static str) -> Self {
        Diagnostic {
            format: "inkluse-diagnostic-1",
            software: software.to_owned(),
            step,
            ..Default::default()
        }
    }

    /// Describes the folder `source` holds: one level into
    /// `SignalBackups`, into each snapshot and into `files`.
    pub fn describe_folder<S: Source>(&mut self, source: &S) {
        let Ok(top) = source.list("") else {
            *self
                .folder
                .entry("the chosen folder cannot be listed".into())
                .or_default() += 1;
            return;
        };
        let base = if top.iter().any(|e| e.is_dir && e.name == ROOT) {
            *self.folder.entry(ROOT.into()).or_default() += 1;
            ROOT.to_owned()
        } else {
            *self
                .folder
                .entry("no SignalBackups folder".into())
                .or_default() += 1;
            String::new()
        };
        let Ok(entries) = source.list(&base) else {
            *self
                .folder
                .entry("SignalBackups cannot be listed".into())
                .or_default() += 1;
            return;
        };
        let path = |n: &str| {
            if base.is_empty() {
                n.to_owned()
            } else {
                format!("{base}/{n}")
            }
        };
        for e in entries {
            let pattern = pattern(&e);
            *self.folder.entry(pattern.into()).or_default() += 1;
            if !e.is_dir {
                self.size(e.size);
                continue;
            }
            let Ok(inside) = source.list(&path(&e.name)) else {
                *self
                    .folder
                    .entry(format!("{pattern}: cannot be listed"))
                    .or_default() += 1;
                continue;
            };
            for i in inside {
                let what = if pattern == "files" {
                    if i.is_dir
                        && i.name.len() == 2
                        && i.name.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        "files/<2 hex>".to_owned()
                    } else {
                        "files/<other>".to_owned()
                    }
                } else {
                    match (i.is_dir, i.name.as_str()) {
                        (false, n @ ("main" | "metadata" | "files")) => format!("{pattern}/{n}"),
                        (true, _) => format!("{pattern}/<folder>"),
                        _ => format!("{pattern}/<other file>"),
                    }
                };
                *self.folder.entry(what).or_default() += 1;
                if i.is_dir {
                    if pattern == "files" {
                        if let Ok(files) = source.list(&format!("{}/{}", path(&e.name), i.name)) {
                            for f in files {
                                let hexname = f.name.len() == 64
                                    && f.name.bytes().all(|b| b.is_ascii_hexdigit());
                                let k = if hexname { "attachment" } else { "other" };
                                *self
                                    .folder
                                    .entry(format!("files/<2 hex>/<{k}>"))
                                    .or_default() += 1;
                                self.size(f.size);
                            }
                        }
                    }
                } else {
                    self.size(i.size);
                }
            }
        }
    }

    fn size(&mut self, size: u64) {
        let bucket = if size == 0 {
            "0".to_owned()
        } else {
            format!("2^{}", 63 - size.leading_zeros())
        };
        *self.sizes.entry(bucket).or_default() += 1;
    }

    pub fn to_text(&self) -> String {
        serde_json::to_string_pretty(self).expect("serializable")
    }
}

/// The pattern an entry's name matches; never the name itself.
fn pattern(e: &Entry) -> &'static str {
    match (e.is_dir, e.name.as_str()) {
        (true, "files") => "files",
        (true, n) if snapshot_time_ms(n).is_some() => "<snapshot>",
        (true, n) if n.starts_with(SNAPSHOT_PREFIX) && n.ends_with("-tmp") => {
            "<snapshot being written>"
        }
        (true, n) if n.starts_with(SNAPSHOT_PREFIX) => "<snapshot-like folder>",
        (true, _) => "<other folder>",
        (false, _) => "<other file>",
    }
}
