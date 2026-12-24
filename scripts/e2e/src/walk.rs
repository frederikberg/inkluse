//! The host side of the Android emulator walk (`apps/android/tooling/
//! emulator_e2e.py --fixture-vault …`) against a real vault: the protocol of
//! `crates/mobile/examples/fixture-vault.rs`, with that example's mock vault
//! replaced by the vault at `INKLUSE_E2E_VAULT_URL`, the sign-in by the token
//! in `INKLUSE_E2E_TOKEN_FILE`, and its fixed archive key by a new one the
//! app creates the archive with. `archive` reads the real vault's archive;
//! `reference <n>` is the import library's own run of the same nights into a
//! folder vault under the same archive key.

use std::io::BufRead;
use std::path::Path;
use std::time::Duration;

use inkluse_client::owner::{self, Owner};
use inkluse_client::status::Memory;
use inkluse_client::store::Store;
use inkluse_client::store::folder::{FolderMode, FolderStore};
use inkluse_client::store::http::{HttpStore, StaticToken};
use inkluse_core::keys::ArchiveKey;
use inkluse_core::sig::Signer;
use inkluse_core::text::{TextKind, encode};
use inkluse_fixtures::signal_folder::{Profile, Shape, SignalFolder};
use inkluse_import::{ImportOptions, Importer, Keys, Mode, RunResult, StoreRequest};
use inkluse_signal_backup::PathSource;
use serde_json::json;

use crate::{CHANGES, Result, SETTINGS, say};

fn env(name: &str) -> Result<String> {
    std::env::var(name).map_err(|_| format!("{name} is not set").into())
}

pub fn serve(dir: &Path, large: bool, epoch_ms: Option<u64>) -> Result<()> {
    let vault = env("INKLUSE_E2E_VAULT_URL")?;
    let token = std::fs::read_to_string(env("INKLUSE_E2E_TOKEN_FILE")?)?
        .trim()
        .to_string();
    let mut profile = if large {
        Profile::large()
    } else {
        Profile::standard()
    };
    if let Some(epoch_ms) = epoch_ms {
        profile.epoch_ms = epoch_ms;
    }
    let key = ArchiveKey::generate();
    let owner = Owner::new(ArchiveKey::from_bytes(*key.as_bytes()));
    let signal = SignalFolder::new(&dir.join("phone"), profile)?;
    say(json!({
        "vault_url": vault,
        "archive_key": encode(TextKind::ArchiveKey, key.as_bytes())?,
        "token": token,
        "recovery_key": signal.recovery_key,
        "phone": dir.join("phone"),
    }));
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
            (Some("archive"), None) => {
                let store = HttpStore::new(
                    &vault,
                    owner.owner_anchor,
                    Box::new(StaticToken(token.clone())),
                    Duration::from_secs(300),
                );
                content(&store, &owner)?
            }
            (Some("reference"), Some(Ok(n))) => reference(&key, n, epoch_ms)?,
            _ => return Err(format!("unknown command: {line}").into()),
        };
        say(answer);
    }
    Ok(())
}

/// The archive `store` holds, opened with a read key the owner issues.
fn content<S: Store + owner::Place>(store: &S, owner: &Owner) -> Result<serde_json::Value> {
    let issued = owner::issue_read_key(
        store,
        owner,
        &mut Memory::new(&owner.owner_anchor),
        inkluse_client::now_ms(),
    )?;
    let mut v = crate::archive::describe(store, &issued.read_key)?;
    // The walk compares exactly what fixture-vault describes.
    if let Some(o) = v.as_object_mut() {
        o.retain(|k, _| matches!(k.as_str(), "identities" | "media" | "findings"));
    }
    Ok(v)
}

/// One uninterrupted import of each night up to `nights`, through the
/// import library into a folder vault, as fixture-vault makes it.
fn reference(key: &ArchiveKey, nights: u32, epoch_ms: Option<u64>) -> Result<serde_json::Value> {
    let tmp = tempfile::tempdir()?;
    let owner = Owner::new(ArchiveKey::from_bytes(*key.as_bytes()));
    let mut profile = Profile::standard();
    if let Some(epoch_ms) = epoch_ms {
        profile.epoch_ms = epoch_ms;
    }
    let signal = SignalFolder::new(&tmp.path().join("phone"), profile)?;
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
    let importer = Importer::new(&tmp.path().join("state"), SETTINGS, "inkluse-e2e")?;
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
    content(&FolderStore::open(&vault, FolderMode::Vault)?, &owner)
}
