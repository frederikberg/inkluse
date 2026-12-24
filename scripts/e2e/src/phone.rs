//! A phone made of the phone library: every act is one call of
//! `inkluse_mobile`, the surface the apps' generated Swift and Kotlin call,
//! with this program as the app around it. What an app keeps in its secure
//! store (device secret, read key, Signal's backup key) and its settings
//! (vault, sign-in) live in `<state>/phone.json`; the library's own state
//! directory is `<state>/library`. The archive key comes from a file per
//! act, as the person pastes it from the password manager.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use clap::Subcommand;
use inkluse_client::read_key::ReadKey;
use inkluse_client::store::http::{HttpStore, StaticToken};
use inkluse_core::text::{hex_decode, hex_encode};
use inkluse_mobile::{
    ArchiveState, EnrolRequest, Importer, LocalStatus, MobileError, OtherDevice, OtherDeviceAction,
    RunKeys, RunListener, RunMode, RunOutcome, RunPhase, TokenProvider,
};
use serde_json::{Value, json};

use crate::{Result, say};

/// The software name the phone's records carry.
const SOFTWARE: &str = "inkluse-e2e phone";

#[derive(Subcommand)]
pub enum Act {
    /// Setup: sign in, the device key, the archive key (a new archive with
    /// --create), enrol, Signal's recovery key
    Setup {
        #[arg(long)]
        vault: String,
        /// The sign-in: a file holding the current access token
        #[arg(long)]
        token_file: PathBuf,
        /// The archive key: read, or with --create made and written
        #[arg(long)]
        archive_key_file: PathBuf,
        #[arg(long)]
        create: bool,
        /// Another device and the answer to it: `<id>=stop` (not in use any
        /// more) or `<id>=revoke` (lost or stolen)
        #[arg(long = "other", value_name = "ID=ANSWER")]
        others: Vec<String>,
        /// Signal's recovery key, as the person pastes it
        #[arg(long)]
        recovery_key_file: PathBuf,
    },
    /// One run over Signal's folder
    Run {
        /// The folder holding SignalBackups
        #[arg(long)]
        folder: PathBuf,
        /// Check only: read the folder, report, upload nothing
        #[arg(long, conflicts_with = "past_breaker")]
        check: bool,
        /// Import anyway past a tripped breaker
        #[arg(long)]
        past_breaker: bool,
        #[arg(long)]
        budget_seconds: Option<u32>,
        /// The process ends, as an app the system kills, inside the media
        /// phase once this many bytes went up in the run
        #[arg(long, value_name = "BYTES")]
        end_in_media_after: Option<u64>,
        /// The run is cancelled when the media phase starts, as when the
        /// system ends the app's background time
        #[arg(long)]
        cancel_in_media: bool,
    },
    /// The local status, from the library's state alone
    Status,
    /// The archive's state as the archive key shows it
    Look {
        #[arg(long)]
        archive_key_file: PathBuf,
    },
    /// Keys → New read key: a new generation, its read key replaces the
    /// phone's
    Rotate {
        #[arg(long)]
        archive_key_file: PathBuf,
    },
    /// The read key of the current generation, made from the archive key,
    /// replaces the phone's: what the phone does after a rotation elsewhere
    IssueReadKey {
        #[arg(long)]
        archive_key_file: PathBuf,
    },
    /// Another device: not in use any more, or lost
    Retire {
        #[arg(long)]
        archive_key_file: PathBuf,
        #[arg(long)]
        device: String,
        #[arg(long)]
        revoke: bool,
    },
    /// Copy the phone's read key into a file, as the app's Copy does
    ReadKey {
        #[arg(long)]
        to: PathBuf,
    },
    /// What the archive holds, read with the phone's read key
    Describe,
}

/// The app around the library: its settings and secure store.
struct Phone {
    dir: PathBuf,
    vault: String,
    token_file: PathBuf,
    device_id: String,
    device_secret: Vec<u8>,
    read_key: String,
    signal_backup_key: Vec<u8>,
}

impl Phone {
    fn file(dir: &Path) -> PathBuf {
        dir.join("phone.json")
    }

    fn library(&self) -> String {
        self.dir.join("library").to_string_lossy().into_owned()
    }

    fn load(dir: &Path) -> Result<Self> {
        let v: Value = serde_json::from_slice(&std::fs::read(Self::file(dir))?)?;
        let s = |k: &str| -> Result<String> {
            Ok(v[k]
                .as_str()
                .ok_or(format!("phone.json has no {k}"))?
                .to_string())
        };
        Ok(Phone {
            dir: dir.to_path_buf(),
            vault: s("vault")?,
            token_file: s("token_file")?.into(),
            device_id: s("device_id")?,
            device_secret: hex_decode(&s("device_secret")?)?,
            read_key: s("read_key")?,
            signal_backup_key: hex_decode(&s("signal_backup_key")?)?,
        })
    }

    fn save(&self) -> Result<()> {
        let v = json!({
            "vault": self.vault,
            "token_file": self.token_file,
            "device_id": self.device_id,
            "device_secret": hex_encode(&self.device_secret),
            "read_key": self.read_key,
            "signal_backup_key": hex_encode(&self.signal_backup_key),
        });
        std::fs::write(Self::file(&self.dir), v.to_string())?;
        Ok(())
    }

    fn tokens(&self) -> Arc<dyn TokenProvider> {
        Arc::new(FileToken(self.token_file.clone()))
    }
}

/// The sign-in: the access token in a file, read at every request, so the
/// proof can hand a phone a fresh one or take it away.
struct FileToken(PathBuf);

impl TokenProvider for FileToken {
    fn token(&self, _force_refresh: bool) -> std::result::Result<String, MobileError> {
        std::fs::read_to_string(&self.0)
            .map(|t| t.trim().to_string())
            .map_err(|_| MobileError::SignedOut)
    }

    fn device_name(&self) -> String {
        "e2e".into()
    }
}

/// Progress as JSON lines; ends the process or cancels the run in the media
/// phase when asked.
struct Progress {
    end_in_media_after: Option<u64>,
    cancel: Option<Arc<Importer>>,
}

impl RunListener for Progress {
    fn progress(&self, phase: RunPhase, done: u64, total: u64, bytes_sent: u64, bytes_total: u64) {
        say(json!({"progress": {
            "phase": name(&phase), "done": done, "total": total,
            "bytes_sent": bytes_sent, "bytes_total": bytes_total,
        }}));
        if phase == RunPhase::Media && self.end_in_media_after.is_some_and(|n| bytes_sent >= n) {
            say(json!({"ended": {"phase": "media", "bytes_sent": bytes_sent}}));
            // No unwinding and no closing record: the run stops where it is.
            std::process::exit(137);
        }
        if let (RunPhase::Media, Some(importer)) = (phase, &self.cancel) {
            importer.cancel();
        }
    }
}

/// An enum's variant in snake case: `OkMediaWaiting` → `ok_media_waiting`.
fn name(v: &impl std::fmt::Debug) -> String {
    let mut out = String::new();
    for (i, c) in format!("{v:?}").trim_matches('"').chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn ms(t: Option<SystemTime>) -> Value {
    t.and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or(Value::Null, |d| json!(d.as_millis() as u64))
}

fn outcome(o: &RunOutcome) -> Value {
    let r = &o.report;
    json!({
        "result": name(&o.result),
        "reason": o.reason.as_ref().map(name),
        "diagnostic": o.diagnostic,
        "report": {
            "snapshot_written_at_ms": ms(r.snapshot_written_at),
            "signal_version": r.signal_version,
            "messages_new": r.messages_new,
            "messages_changed": r.messages_changed,
            "media_uploaded": r.media_uploaded,
            "bytes_sent": r.bytes_sent,
            "media_not_on_phone": r.media_not_on_phone,
            "media_waiting_for_signal": r.media_waiting_for_signal,
            "media_missing": r.media_missing,
            "media_damaged": r.media_damaged,
            "unknown_field_kinds": r.unknown_field_kinds,
            "account_changed": r.account_changed,
            "breaker": r.breaker.as_ref().map(|b| json!({"known": b.known, "changed": b.changed})),
            "first_look": r.first_look.as_ref().map(|f| json!({
                "messages": f.messages,
                "chats": f.chats,
                "first_message_at_ms": ms(f.first_message_at),
                "last_message_at_ms": ms(f.last_message_at),
                "attachments": f.attachments,
                "attachment_bytes": f.attachment_bytes,
                "attachments_not_on_phone": f.attachments_not_on_phone,
                "signal_backup_bytes": f.signal_backup_bytes,
            })),
        },
    })
}

fn status(s: &LocalStatus) -> Value {
    json!({
        "phone_clock_ms": ms(s.phone_clock),
        "source_clock_ms": ms(s.source_clock),
        "last_result": s.last_result.as_ref().map(name),
        "reason": s.reason.as_ref().map(name),
        "waiting": {
            "messages": s.waiting.messages,
            "media_bytes": s.waiting.media_bytes,
            "media_bytes_for_signal": s.waiting.media_bytes_for_signal,
        },
        "breaker": s.breaker.as_ref().map(|b| json!({"known": b.known, "changed": b.changed})),
        "notify": {
            "source_stale_at_ms": ms(s.notify.source_stale_at),
            "not_running_at_ms": ms(s.notify.not_running_at),
            "needs_you": s.notify.needs_you.as_ref().map(name),
        },
    })
}

fn archive(s: &ArchiveState) -> Value {
    json!({
        "exists": s.exists,
        "directory_version": s.directory_version,
        "generation": s.generation,
        "devices": s.devices.iter().map(|d| json!({
            "id": d.id,
            "software": d.software,
            "watched": d.watched,
            "revoked": d.revoked,
            "last_checkpoint_at_ms": ms(d.last_checkpoint_at),
            "last_seal_at_ms": ms(d.last_seal_at),
            "records_after_last_seal": d.records_after_last_seal,
        })).collect::<Vec<_>>(),
    })
}

fn read(path: &Path) -> Result<String> {
    Ok(std::fs::read_to_string(path)?.trim().to_string())
}

/// An error of the library as the app would show it: its kind and text.
fn refused(e: MobileError) -> Result<()> {
    let debug = format!("{e:?}");
    let kind = debug.split([' ', '{']).next().unwrap_or_default();
    say(json!({"error": {"kind": name(&kind), "message": e.to_string()}}));
    Err(e.into())
}

pub fn act(dir: &Path, act: Act) -> Result<()> {
    match act {
        Act::Setup {
            vault,
            token_file,
            archive_key_file,
            create,
            others,
            recovery_key_file,
        } => setup(
            dir,
            vault,
            token_file,
            &archive_key_file,
            create,
            &others,
            &recovery_key_file,
        ),
        Act::Run {
            folder,
            check,
            past_breaker,
            budget_seconds,
            end_in_media_after,
            cancel_in_media,
        } => {
            let p = Phone::load(dir)?;
            let importer = Importer::new(p.library(), SOFTWARE.into())?;
            let mode = if check {
                RunMode::Check
            } else {
                RunMode::Import {
                    metered_ok: true,
                    budget_seconds,
                    past_breaker,
                    skip_disappearing: false,
                }
            };
            let out = importer.run(
                RunKeys {
                    read_key: p.read_key.clone(),
                    device_secret: p.device_secret.clone(),
                    signal_backup_key: p.signal_backup_key.clone(),
                },
                inkluse_mobile::path_source(folder.to_string_lossy().into_owned()),
                p.tokens(),
                Arc::new(Progress {
                    end_in_media_after,
                    cancel: cancel_in_media.then(|| importer.clone()),
                }),
                mode,
            );
            match out {
                Ok(o) => {
                    say(json!({"outcome": outcome(&o)}));
                    say(json!({"status": status(&importer.status(SystemTime::now())?)}));
                    Ok(())
                }
                Err(e) => refused(e),
            }
        }
        Act::Status => {
            let p = Phone::load(dir)?;
            let importer = Importer::new(p.library(), SOFTWARE.into())?;
            say(json!({"status": status(&importer.status(SystemTime::now())?)}));
            Ok(())
        }
        Act::Look { archive_key_file } => {
            let p = Phone::load(dir)?;
            match inkluse_mobile::look(p.vault.clone(), read(&archive_key_file)?, p.tokens()) {
                Ok(s) => {
                    say(json!({"archive": archive(&s), "this_device": p.device_id}));
                    Ok(())
                }
                Err(e) => refused(e),
            }
        }
        Act::Rotate {
            ref archive_key_file,
        }
        | Act::IssueReadKey {
            ref archive_key_file,
        } => {
            let mut p = Phone::load(dir)?;
            let rotate = matches!(act, Act::Rotate { .. });
            let key = read(archive_key_file)?;
            let made = if rotate {
                inkluse_mobile::rotate(p.vault.clone(), key, p.library(), p.tokens())
            } else {
                inkluse_mobile::issue_read_key(p.vault.clone(), key, p.library(), p.tokens())
            };
            match made {
                Ok(read_key) => {
                    let generations = ReadKey::from_text(&read_key)?.keys.len();
                    p.read_key = read_key;
                    p.save()?;
                    say(json!({"read_key_generations": generations}));
                    Ok(())
                }
                Err(e) => refused(e),
            }
        }
        Act::Retire {
            archive_key_file,
            device,
            revoke,
        } => {
            let p = Phone::load(dir)?;
            let action = if revoke {
                OtherDeviceAction::Revoke
            } else {
                OtherDeviceAction::StopWatching
            };
            match inkluse_mobile::retire(
                p.vault.clone(),
                read(&archive_key_file)?,
                p.library(),
                device,
                action,
                p.tokens(),
            ) {
                Ok(s) => {
                    say(json!({"archive": archive(&s)}));
                    Ok(())
                }
                Err(e) => refused(e),
            }
        }
        Act::ReadKey { to } => {
            let p = Phone::load(dir)?;
            std::fs::write(&to, &p.read_key)?;
            say(json!({"read_key_to": to}));
            Ok(())
        }
        Act::Describe => {
            let p = Phone::load(dir)?;
            let rk = ReadKey::from_text(&p.read_key)?;
            let store = HttpStore::new(
                &p.vault,
                rk.owner_anchor,
                Box::new(StaticToken(read(&p.token_file)?)),
                std::time::Duration::from_secs(300),
            );
            say(json!({"describe": crate::archive::describe(&store, &p.read_key)?}));
            Ok(())
        }
    }
}

fn setup(
    dir: &Path,
    vault: String,
    token_file: PathBuf,
    archive_key_file: &Path,
    create: bool,
    others: &[String],
    recovery_key_file: &Path,
) -> Result<()> {
    std::fs::create_dir_all(dir.join("library"))?;
    let tokens: Arc<dyn TokenProvider> = Arc::new(FileToken(token_file.clone()));
    let archives = inkluse_mobile::my_archives(vault.clone(), tokens.clone())?;
    // The device key first, kept before anything is signed with it.
    let device = inkluse_mobile::new_device()?;
    let archive_key = if create {
        if archive_key_file.exists() {
            return Err("--create would replace an archive key".into());
        }
        let k = inkluse_mobile::new_archive_key()?;
        std::fs::write(archive_key_file, &k)?;
        k
    } else {
        read(archive_key_file)?
    };
    let anchor = inkluse_mobile::parse_archive_key(archive_key.clone())?.anchor;
    let before = inkluse_mobile::look(vault.clone(), archive_key.clone(), tokens.clone())?;
    let others = others
        .iter()
        .map(|o| {
            let (id, answer) = o.split_once('=').ok_or("--other is <id>=stop|revoke")?;
            let action = match answer {
                "stop" => OtherDeviceAction::StopWatching,
                "revoke" => OtherDeviceAction::Revoke,
                _ => {
                    return Err(Box::<dyn std::error::Error + Send + Sync>::from(
                        "--other is <id>=stop|revoke",
                    ));
                }
            };
            Ok(OtherDevice {
                device: id.to_string(),
                action,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let enrolled = inkluse_mobile::enrol(
        EnrolRequest {
            vault_url: vault.clone(),
            archive_key,
            device_secret: device.device_secret.clone(),
            state_dir: dir.join("library").to_string_lossy().into_owned(),
            others,
            invite_code: None,
        },
        tokens,
    )?;
    let signal_backup_key = inkluse_mobile::signal_backup_key(read(recovery_key_file)?)?;
    Phone {
        dir: dir.to_path_buf(),
        vault,
        token_file,
        device_id: enrolled.device_id.clone(),
        device_secret: device.device_secret,
        read_key: enrolled.read_key,
        signal_backup_key,
    }
    .save()?;
    say(json!({"setup": {
        "archives_before": archives.iter().map(|a| json!({"anchor": a.anchor, "role": a.role})).collect::<Vec<_>>(),
        "anchor": anchor,
        "before": archive(&before),
        "device_id": enrolled.device_id,
        "generation": enrolled.generation,
        "directory_version": enrolled.directory_version,
    }}));
    Ok(())
}
