//! Configuration, in layers: the built-in defaults (`config/cli.toml`), what
//! the first sync wrote from a read key (`<state_dir>/archive.toml`), the
//! user's file, flags. A value with no default is asked for by the command
//! that needs it, naming the key.

use std::path::{Path, PathBuf};
use std::time::Duration;

use inkluse_client::clocks::Thresholds;
use inkluse_replica::Seatbelts;
use serde::Deserialize;

use crate::fail::{Fail, Result};

pub const DEFAULTS: &str = include_str!("../../../config/cli.toml");

/// The file the first sync and `init` write, in the state directory.
const WRITTEN: &str = "archive.toml";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    vault: Option<String>,
    anchor: Option<String>,
    read_key_from: Option<String>,
    archive_key_from: Option<String>,
    token_from: Option<String>,
    signal_key_from: Option<String>,
    local_copy: String,
    state_dir: String,
    agent_chats: Option<Vec<String>>,
    hidden_chats: Vec<String>,
    page_size: u32,
    timeout_seconds: u64,
    clocks: Clocks,
    limits: Limits,
    operator: Operator,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Clocks {
    warning_hours: i64,
    alarm_hours: i64,
    seal_warning_days: i64,
    seal_alarm_days: i64,
    skew_minutes: i64,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub search: u32,
    pub people: u32,
    pub read_before: u32,
    pub read_after: u32,
    pub sql_rows: usize,
    pub sql_seconds: u64,
    pub media_bytes: u64,
}

/// The defaults of `inkluse operator invite`.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Operator {
    pub invite_quota: String,
    pub invite_days: u32,
}

/// The keys the written file may hold.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    #[allow(dead_code)]
    vault: Option<String>,
    #[allow(dead_code)]
    anchor: Option<String>,
}

/// What the flags set; each overrides the file.
#[derive(Default)]
pub struct Overrides {
    pub vault: Option<String>,
    pub read_key_from: Option<String>,
    pub archive_key_from: Option<String>,
    pub include_hidden: bool,
    pub include_unaccepted: bool,
}

pub struct Config {
    pub vault: Option<String>,
    pub anchor: Option<String>,
    pub read_key_from: Option<String>,
    pub archive_key_from: Option<String>,
    pub token_from: Option<String>,
    pub signal_key_from: Option<String>,
    pub local_copy: PathBuf,
    pub state_dir: PathBuf,
    pub seatbelts: Seatbelts,
    pub page_size: u32,
    pub timeout: Duration,
    pub thresholds: Thresholds,
    pub limits: Limits,
    pub operator: Operator,
}

/// `~/` at the start of a path is the home directory.
pub fn expand(path: &str) -> PathBuf {
    match path.strip_prefix("~/") {
        Some(rest) => std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default()
            .join(rest),
        None => PathBuf::from(path),
    }
}

/// Puts `over` onto `base`, table by table.
fn merge(base: &mut toml::Table, over: toml::Table) {
    for (k, v) in over {
        match (base.get_mut(&k), v) {
            (Some(toml::Value::Table(b)), toml::Value::Table(o)) => merge(b, o),
            (_, v) => {
                base.insert(k, v);
            }
        }
    }
}

/// The user's file: the one `--config` names (which must exist), else
/// `$XDG_CONFIG_HOME/inkluse/config.toml` or `~/.config/inkluse/config.toml`
/// when it exists.
fn user_file(named: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = named {
        return Some(p.to_path_buf());
    }
    let dir = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(dir.join("inkluse").join("config.toml")).filter(|p| p.exists())
}

fn read_table(path: &Path) -> Result<toml::Table> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| Fail::usage(format!("config file {}: {e}", path.display())))?;
    text.parse()
        .map_err(|e| Fail::usage(format!("config file {}: {e}", path.display())))
}

impl Config {
    pub fn load(named: Option<&Path>, flags: Overrides) -> Result<Self> {
        let defaults: toml::Table = DEFAULTS.parse().expect("the built-in defaults parse");
        let user = user_file(named)
            .map(|p| read_table(&p).map(|t| (p, t)))
            .transpose()?;
        // The state directory decides where the written file is.
        let mut first = defaults.clone();
        if let Some((_, t)) = &user {
            merge(&mut first, t.clone());
        }
        let written = expand(first["state_dir"].as_str().unwrap_or_default()).join(WRITTEN);
        let mut table = defaults;
        if written.exists() {
            let t = read_table(&written)?;
            let _: Written = t
                .clone()
                .try_into()
                .map_err(|e| Fail::usage(format!("config file {}: {e}", written.display())))?;
            merge(&mut table, t);
        }
        if let Some((_, t)) = &user {
            merge(&mut table, t.clone());
        }
        let f: File = table.try_into().map_err(|e| {
            Fail::usage(match &user {
                Some((p, _)) => format!("config file {}: {e}", p.display()),
                None => format!("configuration: {e}"),
            })
        })?;
        let hours = |h: i64| h * 3_600_000;
        let chats = |key: &str, entries: Vec<String>| -> Result<Vec<String>> {
            entries
                .into_iter()
                .map(|e| {
                    Seatbelts::chat_name(&e).ok_or_else(|| {
                        Fail::usage(format!(
                            "{key}: {e:?} names no chat; use an id as `inkluse chats` or `inkluse people` prints it"
                        ))
                    })
                })
                .collect()
        };
        Ok(Config {
            vault: flags.vault.or(f.vault),
            anchor: f.anchor,
            read_key_from: flags.read_key_from.or(f.read_key_from),
            archive_key_from: flags.archive_key_from.or(f.archive_key_from),
            token_from: f.token_from,
            signal_key_from: f.signal_key_from,
            local_copy: expand(&f.local_copy),
            state_dir: expand(&f.state_dir),
            seatbelts: Seatbelts {
                agent_chats: f.agent_chats.map(|a| chats("agent_chats", a)).transpose()?,
                hidden_chats: chats("hidden_chats", f.hidden_chats)?,
                include_hidden: flags.include_hidden,
                include_unaccepted: flags.include_unaccepted,
            },
            page_size: f.page_size,
            timeout: Duration::from_secs(f.timeout_seconds),
            thresholds: Thresholds {
                warning_ms: hours(f.clocks.warning_hours),
                alarm_ms: hours(f.clocks.alarm_hours),
                seal_warning_ms: hours(f.clocks.seal_warning_days * 24),
                seal_alarm_ms: hours(f.clocks.seal_alarm_days * 24),
                skew_ms: f.clocks.skew_minutes * 60_000,
            },
            limits: f.limits,
            operator: f.operator,
        })
    }

    /// The memory of what this computer verified (format.md §10.3).
    pub fn memory_path(&self) -> PathBuf {
        self.state_dir.join("memory.json")
    }

    /// The importer's state: this computer's device key, its writer and what
    /// its runs remember.
    pub fn import_dir(&self) -> PathBuf {
        self.state_dir.join("import")
    }

    /// Writes `vault` and `anchor` into the written layer, keeping what it
    /// holds already.
    pub fn write_archive(&self, vault: Option<&str>, anchor: &str) -> Result<()> {
        let path = self.state_dir.join(WRITTEN);
        let mut t = if path.exists() {
            read_table(&path)?
        } else {
            toml::Table::new()
        };
        if let Some(v) = vault {
            t.insert("vault".into(), v.into());
        }
        t.insert("anchor".into(), anchor.into());
        let text = format!(
            "# Written by inkluse from the read key it was given; the user's\n\
             # configuration file overrides it.\n{t}"
        );
        crate::vault::write_private(&path, text.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_layers_override_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let user = dir.path().join("config.toml");
        std::fs::write(
            &user,
            format!(
                "state_dir = {:?}\npage_size = 7\n[clocks]\nskew_minutes = 1\n",
                state.display().to_string()
            ),
        )
        .unwrap();
        let c = Config::load(Some(&user), Overrides::default()).unwrap();
        assert_eq!(c.page_size, 7);
        assert_eq!(c.thresholds.skew_ms, 60_000);
        assert_eq!(c.thresholds.warning_ms, 48 * 3_600_000);
        assert_eq!(c.anchor, None);

        c.write_archive(Some("https://written.example"), "inkluse-anchor-1.a.b")
            .unwrap();
        let c = Config::load(Some(&user), Overrides::default()).unwrap();
        assert_eq!(c.vault.as_deref(), Some("https://written.example"));
        assert_eq!(c.anchor.as_deref(), Some("inkluse-anchor-1.a.b"));
        // the user's file wins over what was written, a flag over both
        let mut text = std::fs::read_to_string(&user).unwrap();
        text = format!("vault = \"https://mine.example\"\n{text}");
        std::fs::write(&user, text).unwrap();
        let c = Config::load(Some(&user), Overrides::default()).unwrap();
        assert_eq!(c.vault.as_deref(), Some("https://mine.example"));
        let flags = Overrides {
            vault: Some("/folder".into()),
            ..Overrides::default()
        };
        assert_eq!(
            Config::load(Some(&user), flags).unwrap().vault.as_deref(),
            Some("/folder")
        );

        std::fs::write(&user, "no_such_key = 1\n").unwrap();
        assert!(Config::load(Some(&user), Overrides::default()).is_err());
    }

    #[test]
    fn a_chat_list_entry_that_names_no_chat_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("config.toml");
        let state = format!("state_dir = {:?}\n", dir.path().display().to_string());
        std::fs::write(
            &user,
            format!("{state}hidden_chats = [\" AcI:A1A1A1A1-a1a1-a1a1-a1a1-a1a1a1a1a1a1\"]\n"),
        )
        .unwrap();
        let c = Config::load(Some(&user), Overrides::default()).unwrap();
        assert_eq!(
            c.seatbelts.hidden_chats,
            ["aci:a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1"]
        );
        for list in ["hidden_chats = [\"Alice\"]", "agent_chats = [\"aci:a1a1\"]"] {
            std::fs::write(&user, format!("{state}{list}\n")).unwrap();
            let e = Config::load(Some(&user), Overrides::default())
                .err()
                .unwrap();
            assert_eq!(e.code, crate::fail::Code::Usage, "{list}");
        }
    }
}
