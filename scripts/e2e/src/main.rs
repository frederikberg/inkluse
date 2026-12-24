//! The Rust side of the end-to-end proof that `scripts/e2e/proof.py` drives:
//! Signal's folder for an invented account, a phone made of the phone
//! library (`crates/mobile`, the calls the apps' bindings make) against a
//! real vault, and the host side of the Android emulator walk pointed at a
//! real vault instead of the mock.
//!
//! - `seed <dir> --night <n> [--shape …] [--plant date-received]` writes
//!   night `n` of the history into `<dir>/SignalBackups` and prints what it
//!   wrote; night 0 only prints Signal's recovery key, as Signal shows it
//!   when backups are switched on. `seed-file` writes one attachment's file
//!   as Signal received it.
//! - `phone <state> <act>`: one call of the phone library on the phone whose
//!   keys and settings live in `<state>`; see [`phone`].
//! - `walk-vault <dir> [--large]`: `crates/mobile/examples/fixture-vault.rs`'s
//!   protocol against the vault named by `INKLUSE_E2E_VAULT_URL`, signed in
//!   with the token in `INKLUSE_E2E_TOKEN_FILE`; see [`walk`].
//!
//! Every answer is one JSON document per line on standard output.

mod archive;
mod phone;
mod walk;

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand, ValueEnum};
use inkluse_core::text::hex_encode;
use inkluse_fixtures::signal_folder::{
    BUSY_FIRST, Changes, Profile, Shape, SignalFolder, VOICE_SECONDS,
};
use inkluse_model::signal::chat_item;
use serde_json::json;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

/// The import's settings, the ones the phone library builds in.
pub const SETTINGS: &str = include_str!("../../../config/import.json5");

/// What every night after the first adds and changes.
pub const CHANGES: Changes = Changes {
    new: 5,
    changed: 3,
    volatile: 4,
};

#[derive(Parser)]
#[command(name = "inkluse-e2e", about = "The phone side of the end-to-end proof")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Which {
    /// Tens of thousands of messages, hundreds of attachments, one video
    Person,
    /// A few chats and a hundred messages
    Standard,
    /// Many messages, few attachments
    Large,
}

#[derive(Clone, Copy, ValueEnum)]
enum ShapeArg {
    Complete,
    IosWriting,
    AndroidWriting,
}

#[derive(Clone, Copy, ValueEnum)]
enum Plant {
    /// Every incoming message's received time moves by a millisecond
    DateReceived,
}

#[derive(clap::Args)]
struct Folder {
    /// The folder that holds (or will hold) SignalBackups
    dir: PathBuf,
    #[arg(long, value_enum, default_value = "person")]
    profile: Which,
    /// The history's time base in ms (Profile::epoch_ms); the profile's own
    /// when absent
    #[arg(long)]
    epoch_ms: Option<u64>,
    /// A busy night (Profile::busy_night): from this night on…
    #[arg(long, requires = "busy_messages")]
    busy_night: Option<u32>,
    /// …this many more messages
    #[arg(long, requires = "busy_night")]
    busy_messages: Option<usize>,
}

impl Folder {
    fn profile(&self) -> Profile {
        let mut p = profile(self.profile, self.epoch_ms);
        p.busy_night = self.busy_night.zip(self.busy_messages);
        p
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Write one night of Signal's backup (0: none yet, the recovery key only)
    Seed {
        #[command(flatten)]
        folder: Folder,
        #[arg(long)]
        night: u32,
        #[arg(long, value_enum, default_value = "complete")]
        shape: ShapeArg,
        #[arg(long, value_enum)]
        plant: Option<Plant>,
    },
    /// Write the file of message `message`'s attachment as on night `night`
    SeedFile {
        #[command(flatten)]
        folder: Folder,
        #[arg(long)]
        night: u32,
        #[arg(long)]
        message: usize,
        #[arg(long)]
        out: PathBuf,
    },
    /// One act of the phone library
    Phone {
        /// The phone's state: its keys, settings and the library's state
        state: PathBuf,
        #[command(subcommand)]
        act: phone::Act,
    },
    /// The emulator walk's host side against a real vault
    WalkVault {
        dir: PathBuf,
        #[arg(long)]
        large: bool,
        /// The history's time base in ms; the profile's own when absent
        #[arg(long)]
        epoch_ms: Option<u64>,
    },
}

pub fn profile(which: Which, epoch_ms: Option<u64>) -> Profile {
    let mut p = match which {
        Which::Person => Profile::person(epoch_ms.unwrap_or(Profile::standard().epoch_ms)),
        Which::Standard => Profile::standard(),
        Which::Large => Profile::large(),
    };
    if let Some(e) = epoch_ms {
        p.epoch_ms = e;
    }
    p
}

fn signal_folder(f: &Folder) -> Result<SignalFolder> {
    SignalFolder::new(&f.dir, f.profile())
}

pub fn say(v: serde_json::Value) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    // A closed standard output ends the program at its next line anyway.
    let _ = writeln!(out, "{v}").and_then(|()| out.flush());
}

fn seed(f: &Folder, night: u32, shape: ShapeArg, plant: Option<Plant>) -> Result<()> {
    let signal = signal_folder(f)?;
    if night == 0 {
        // Backups switched on in Signal: the recovery key is shown, no backup is written yet.
        say(json!({"root": signal.root(), "recovery_key": signal.recovery_key}));
        return Ok(());
    }
    let shape = match shape {
        ShapeArg::Complete => Shape::Complete,
        ShapeArg::IosWriting => Shape::IosWriting,
        ShapeArg::AndroidWriting => Shape::AndroidWriting,
    };
    let n = match plant {
        None => signal.write_night(night, &CHANGES, shape)?,
        Some(Plant::DateReceived) => signal.write_night_with(night, &CHANGES, shape, &|i| {
            if let Some(chat_item::DirectionalDetails::Incoming(d)) = &mut i.directional_details {
                d.date_received += 1;
            }
        })?,
    };
    let profile = f.profile();
    let newest = match profile.busy_night {
        Some((busy, count)) if night >= busy => BUSY_FIRST + count - 1,
        _ => n.messages - 1,
    };
    say(json!({
        "newest_message": newest,
        "root": signal.root(),
        "recovery_key": signal.recovery_key,
        "snapshot": n.snapshot,
        "backup_time_ms": n.backup_time_ms,
        "messages": n.messages,
        "chats": profile.chats,
        "frames": n.frames,
        "changed": n.changed,
        "volatile": n.volatile,
        "late_download": n.late_download,
        "video_message": profile.video_message(),
        "voice_message": profile.voice_message(),
        "voice_seconds": VOICE_SECONDS,
        "edited_message": profile.edited_message(),
        "attachments": n.attachments.iter().map(|a| json!({
            "message": a.message,
            "plaintext_hash": hex_encode(&a.plaintext_hash),
            "size": a.size,
            "on_phone": a.local_key.is_some(),
        })).collect::<Vec<_>>(),
    }));
    Ok(())
}

fn seed_file(f: &Folder, night: u32, message: usize, out: &Path) -> Result<()> {
    let signal = signal_folder(f)?;
    let file = signal
        .attachment_file(night, &CHANGES, message)
        .ok_or("that message has no attachment")?;
    std::fs::write(out, &file.plaintext)?;
    say(json!({
        "plaintext_hash": hex_encode(&file.plaintext_hash()),
        "size": file.plaintext.len(),
    }));
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Cmd::Seed {
            folder,
            night,
            shape,
            plant,
        } => seed(&folder, night, shape, plant),
        Cmd::SeedFile {
            folder,
            night,
            message,
            out,
        } => seed_file(&folder, night, message, &out),
        Cmd::Phone { state, act } => phone::act(&state, act),
        Cmd::WalkVault {
            dir,
            large,
            epoch_ms,
        } => walk::serve(&dir, large, epoch_ms),
    }
}
