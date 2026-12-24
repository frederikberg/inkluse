//! The other side of the JVM test of the bindings: a synthetic Signal folder
//! and the mock vault, for an app built on the generated Kotlin to import
//! from and into, and the archive the import makes of the same nights when
//! called directly in Rust.
//!
//! `fixture-vault <dir> [--large] [--epoch-ms <ms>]` creates `<dir>/phone` (the folder a
//! source reads) and an empty mock vault under `<dir>/vault`, prints one JSON
//! line (`vault_url`, `archive_key`, `token`, `recovery_key`, `phone`) and
//! then answers commands on standard input, one JSON line each:
//! - `night <n> [complete|ios-writing|android-writing]`: Signal writes night
//!   `n` (1 or 2) in that shape, complete when none is named. Writing the
//!   same night again in another shape continues it, as Signal finishing a
//!   backup does;
//! - `archive`: what the mock vault's archive holds;
//! - `reference <n>`: what the archive holds after one uninterrupted import
//!   of each night up to `n`, made by the import library itself in a folder
//!   vault (standard profile only).
//!
//! `--large` writes the large profile (many messages over many chats, few
//! attachments) instead of the standard one. `--epoch-ms` dates the history
//! from that time instead of the profile's own (`Profile::epoch_ms`): night
//! `n` is backed up `n` days after it. The mock vault answers on the
//! first free port of `inkluse_client::mock::PORTS`, on 127.0.0.1 only.
//!
//! It stops at the end of its input. An archive is described by the
//! identities of its observations and Signal's plaintext hashes of its
//! media, which are the same whichever device wrote them.

use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::Path;

use inkluse_client::mock::{Gate, MockVault};
use inkluse_client::owner::{self, Owner};
use inkluse_client::read_key::ReadKey;
use inkluse_client::reader::{
    Consumer, ConsumerError, EntryContent, Reader, ReaderConfig, VerifiedEntry, VerifiedRedaction,
};
use inkluse_client::status::Memory;
use inkluse_client::store::Store;
use inkluse_client::store::folder::{FolderMode, FolderStore};
use inkluse_core::keys::{ArchiveKey, DeviceId};
use inkluse_core::proto;
use inkluse_core::record::Position;
use inkluse_core::sig::Signer;
use inkluse_core::text::{TextKind, b64url_encode, encode, hex_encode};
use inkluse_fixtures::signal_folder::{Changes, Profile, Shape, SignalFolder};
use inkluse_import::{ImportOptions, Importer, Keys, Mode, RunResult, StoreRequest};
use inkluse_signal_backup::PathSource;
use prost::Message;
use serde_json::json;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The archive key of the import library's own tests.
const ARCHIVE_KEY: [u8; 64] = [3; 64];

/// What night 2 adds and changes, as in the import library's own tests.
const CHANGES: Changes = Changes {
    new: 5,
    changed: 3,
    volatile: 4,
};

const SETTINGS: &str = include_str!("../../../config/import.json5");

fn main() -> Result<()> {
    let usage = "usage: fixture-vault <dir> [--large] [--epoch-ms <ms>]";
    let mut args = std::env::args().skip(1);
    let dir = args.next().ok_or(usage)?;
    let mut large = false;
    let mut epoch_ms = Profile::standard().epoch_ms;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--large" => large = true,
            "--epoch-ms" => epoch_ms = args.next().and_then(|v| v.parse().ok()).ok_or(usage)?,
            _ => return Err(usage.into()),
        }
    }
    let standard = Profile {
        epoch_ms,
        ..Profile::standard()
    };
    let profile = if large {
        Profile {
            epoch_ms,
            ..Profile::large()
        }
    } else {
        standard.clone()
    };
    let dir = Path::new(&dir);
    let owner = Owner::new(ArchiveKey::from_bytes(ARCHIVE_KEY));
    let signal = SignalFolder::new(&dir.join("phone"), profile)?;
    let token = jwt("https://sign-in.test", "phone");
    let vault = MockVault::start_empty(
        &dir.join("vault"),
        &owner.owner_anchor,
        &token,
        Gate::Unauthorized,
    )?;
    let mut out = std::io::stdout().lock();
    let say = |out: &mut std::io::StdoutLock<'_>, v: serde_json::Value| -> Result<()> {
        writeln!(out, "{v}")?;
        Ok(out.flush()?)
    };
    say(
        &mut out,
        json!({
            "vault_url": vault.url(),
            "archive_key": encode(TextKind::ArchiveKey, &ARCHIVE_KEY)?,
            "token": token,
            "recovery_key": signal.recovery_key,
            "phone": dir.join("phone"),
        }),
    )?;
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        let mut words = line.split_whitespace();
        let answer = match (words.next(), words.next().map(str::parse::<u32>)) {
            (Some("night"), Some(Ok(n))) => {
                let shape = match words.next() {
                    None | Some("complete") => Shape::Complete,
                    Some("ios-writing") => Shape::IosWriting,
                    Some("android-writing") => Shape::AndroidWriting,
                    Some(_) => return Err(format!("unknown shape: {line}").into()),
                };
                let night = signal.write_night(n, &CHANGES, shape)?;
                json!({ "messages": night.messages, "snapshot": night.snapshot })
            }
            (Some("archive"), None) => content(&dir.join("vault"), &owner)?,
            (Some("reference"), Some(Ok(n))) => reference(n, &standard)?,
            _ => return Err(format!("unknown command: {line}").into()),
        };
        say(&mut out, answer)?;
    }
    Ok(())
}

/// An unsigned token in the shape of a sign-in's JWT: the mock reads the
/// caller's subject from it, and an archive's claim names its issuer.
fn jwt(issuer: &str, subject: &str) -> String {
    let part = |v: serde_json::Value| b64url_encode(v.to_string().as_bytes());
    format!(
        "{}.{}.x",
        part(json!({ "alg": "none" })),
        part(json!({ "iss": issuer, "sub": subject }))
    )
}

/// One uninterrupted import of each night up to `nights`, through the import
/// library into a folder vault.
fn reference(nights: u32, profile: &Profile) -> Result<serde_json::Value> {
    let tmp = tempfile::tempdir()?;
    let owner = Owner::new(ArchiveKey::from_bytes(ARCHIVE_KEY));
    let signal = SignalFolder::new(&tmp.path().join("phone"), profile.clone())?;
    let vault = tmp.path().join("vault");
    let folder = FolderStore::create(&vault, &owner.owner_anchor, FolderMode::Vault)?;
    let device = Signer::generate();
    let enrolled = owner::enrol(
        &folder,
        &owner,
        &device.key_set(),
        &[],
        &mut Memory::new(&owner.owner_anchor),
        inkluse_client::now_ms(),
    )?;
    let importer = Importer::new(&tmp.path().join("state"), SETTINGS, "fixture-vault")?;
    let open = |_: StoreRequest<'_>| -> inkluse_client::Result<Box<dyn Store>> {
        Ok(Box::new(FolderStore::open(&vault, FolderMode::Vault)?))
    };
    let secret = device.to_secret_bytes();
    for n in 1..=nights {
        signal.write_night(n, &CHANGES, Shape::Complete)?;
        let out = importer.run(
            &Keys {
                read_key: &enrolled.read_key,
                device_secret: &secret,
                signal_backup_key: &signal.backup_key,
            },
            PathSource::new(tmp.path().join("phone")),
            &open,
            &(),
            Mode::Import(ImportOptions {
                metered_ok: true,
                ..Default::default()
            }),
        )?;
        if out.result != RunResult::Ok {
            return Err(format!("night {n}: {out:?}").into());
        }
    }
    content(&vault, &owner)
}

/// What the archive in the folder vault `vault` holds, verified and opened
/// with a read key of `owner`'s.
fn content(vault: &Path, owner: &Owner) -> Result<serde_json::Value> {
    let store = FolderStore::open(vault, FolderMode::Vault)?;
    let issued = owner::issue_read_key(
        &store,
        owner,
        &mut Memory::new(&owner.owner_anchor),
        inkluse_client::now_ms(),
    )?;
    let rk = ReadKey::from_text(&issued.read_key)?;
    let mut reader = Reader::new(
        ReaderConfig {
            owner_anchor: rk.owner_anchor,
            keys: rk.keys,
            floor: rk.floor,
            page_size: 100,
        },
        None,
    )?;
    let mut held = Held::default();
    let config = inkluse_import::Config::parse(SETTINGS)?;
    let report = reader.sync(
        &store,
        &mut held,
        &config.thresholds(),
        inkluse_client::now_ms(),
    )?;
    Ok(json!({
        "identities": held.identities,
        "media": held.media,
        "findings": report.findings.len(),
    }))
}

/// Lowercase hex of each observation's identity and of each media entry's
/// plaintext hash.
#[derive(Default)]
struct Held {
    identities: BTreeSet<String>,
    media: BTreeSet<String>,
}

impl Consumer for Held {
    fn entry(&mut self, e: &VerifiedEntry<'_>) -> std::result::Result<(), ConsumerError> {
        let EntryContent::Opened(bytes) = e.content else {
            return Err("an entry did not open".into());
        };
        match proto::Entry::decode(bytes)?.kind {
            Some(proto::entry::Kind::Observation(o)) => {
                self.identities.insert(hex_encode(&o.identity));
            }
            Some(proto::entry::Kind::Media(m)) => {
                self.media.insert(hex_encode(&m.signal_plaintext_hash));
            }
            Some(proto::entry::Kind::ImportReport(_)) => {}
            None => return Err("an empty entry".into()),
        }
        Ok(())
    }
    fn sealed(&mut self, _: &DeviceId, _: Position) -> std::result::Result<(), ConsumerError> {
        Ok(())
    }
    fn redaction(&mut self, _: &VerifiedRedaction) -> std::result::Result<(), ConsumerError> {
        Ok(())
    }
    fn retract(
        &mut self,
        _: &DeviceId,
        _: Option<Position>,
    ) -> std::result::Result<(), ConsumerError> {
        Ok(())
    }
    fn commit(&mut self, _: &[u8]) -> std::result::Result<(), ConsumerError> {
        Ok(())
    }
}
