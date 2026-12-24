//! Setup and owner acts: network. The archive key is an argument and is
//! zeroised on return.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use inkluse_client::owner::{self as acts, OtherAction, Owner};
use inkluse_client::status::Memory;
use inkluse_client::store::http::{self, HttpStore};
use inkluse_core::keys::DeviceId;
use inkluse_core::text::{hex_decode, hex_encode};
use zeroize::Zeroizing;

use crate::callbacks::AppTokens;
use crate::keys::{device, owner};
use crate::{MobileError, TokenProvider, config, time};

/// One archive the sign-in is a member of.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ArchiveSummary {
    pub anchor: String,
    /// The vault's role: `reader`, `admin` or `writer:<device>`.
    pub role: String,
    /// When the vault does not state it, none.
    pub created_at: Option<SystemTime>,
}

/// What the vault holds for one archive, verified against its archive key.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ArchiveState {
    pub exists: bool,
    pub directory_version: u64,
    pub generation: u32,
    pub devices: Vec<ArchiveDevice>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ArchiveDevice {
    /// Lowercase hex.
    pub id: String,
    /// What the device says it runs, such as "Inkluse for iPhone 0.2.0";
    /// none where the vault's summary of the archive does not show it.
    pub software: Option<String>,
    pub enrolled_at: SystemTime,
    pub watched: bool,
    /// Revoked: lost, its records after its last valid seal are not
    /// believed.
    pub revoked: bool,
    pub last_checkpoint_at: Option<SystemTime>,
    pub last_seal_at: Option<SystemTime>,
    /// Records after the newest seal; none where that is not known without
    /// reading the device's stream.
    pub records_after_last_seal: Option<u64>,
}

/// The two answers about another device that sign something. A device that
/// stays in use needs no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OtherDeviceAction {
    StopWatching,
    Revoke,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct OtherDevice {
    pub device: String,
    pub action: OtherDeviceAction,
}

#[derive(uniffi::Record)]
pub struct EnrolRequest {
    pub vault_url: String,
    pub archive_key: String,
    pub device_secret: Vec<u8>,
    pub state_dir: String,
    pub others: Vec<OtherDevice>,
    /// The vault's invite code, for a sign-in that is not the vault's
    /// operator and creates the archive.
    #[uniffi(default = None)]
    pub invite_code: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Enrolled {
    pub read_key: String,
    pub device_id: String,
    pub directory_version: u64,
    pub generation: u32,
}

/// What this device remembers of the archive without a key: the newest
/// device list and seals it verified, below which no vault may go.
fn memory_path(state_dir: &str) -> PathBuf {
    Path::new(state_dir).join("memory.json")
}

/// `act` on the vault, with the memory of `state_dir` (or a fresh one). The
/// memory is saved whatever the act's outcome: it holds only what was
/// verified.
fn on_vault<T>(
    vault_url: &str,
    owner: &Owner,
    state_dir: Option<&str>,
    tokens: &Arc<dyn TokenProvider>,
    invite: Option<&str>,
    act: impl Fn(&HttpStore, &mut Memory) -> inkluse_client::Result<T>,
) -> Result<T, MobileError> {
    let timeout = config()?.request_timeout();
    let mut memory = match state_dir {
        None => Memory::new(&owner.owner_anchor),
        Some(dir) => Memory::load(&memory_path(dir), &owner.owner_anchor).map_err(|e| {
            MobileError::Storage {
                detail: e.to_string(),
            }
        })?,
    };
    let mut store = HttpStore::new(
        crate::vault_url(vault_url)?,
        owner.owner_anchor,
        Box::new(AppTokens::new(tokens)),
        timeout,
    );
    if let Some(code) = invite {
        store = store.with_invite(code);
    }
    let out = act(&store, &mut memory);
    if let Some(dir) = state_dir {
        memory.save(&memory_path(dir))?;
    }
    Ok(out?)
}

fn device_id(hex: &str) -> Result<DeviceId, MobileError> {
    hex_decode(hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| MobileError::InvalidKey {
            detail: "a device id is not 32 hex digits".into(),
        })
}

fn action(a: OtherDeviceAction) -> OtherAction {
    match a {
        OtherDeviceAction::StopWatching => OtherAction::StopWatching,
        OtherDeviceAction::Revoke => OtherAction::Revoke,
    }
}

fn state(s: acts::ArchiveState) -> ArchiveState {
    ArchiveState {
        exists: s.exists,
        directory_version: s.directory_version,
        generation: s.generation,
        devices: s
            .devices
            .into_iter()
            .map(|d| ArchiveDevice {
                id: hex_encode(&d.id),
                software: d.software,
                enrolled_at: time(d.enrolled_at_ms).unwrap_or(SystemTime::UNIX_EPOCH),
                watched: d.watched,
                revoked: d.revoked,
                last_checkpoint_at: d.last_checkpoint_at_ms.and_then(time),
                last_seal_at: d.last_seal_at_ms.and_then(time),
                records_after_last_seal: d.records_after_last_seal.map(u64::from),
            })
            .collect(),
    }
}

/// The archives the sign-in is a member of.
#[uniffi::export]
pub fn my_archives(
    vault_url: String,
    tokens: Arc<dyn TokenProvider>,
) -> Result<Vec<ArchiveSummary>, MobileError> {
    let timeout = config()?.request_timeout();
    let list = http::list_tenants(
        crate::vault_url(&vault_url)?,
        &AppTokens::new(&tokens),
        timeout,
    )?;
    Ok(list
        .into_iter()
        .map(|m| ArchiveSummary {
            anchor: hex_encode(&m.owner_anchor),
            role: m.role,
            created_at: m.created_at_ms.and_then(time),
        })
        .collect())
}

/// The state of the archive of `archive_key`, verified.
#[uniffi::export]
pub fn look(
    vault_url: String,
    archive_key: String,
    tokens: Arc<dyn TokenProvider>,
) -> Result<ArchiveState, MobileError> {
    let owner = owner(&Zeroizing::new(archive_key))?;
    on_vault(&vault_url, &owner, None, &tokens, None, |s, m| {
        acts::look(s, &owner, m)
    })
    .map(state)
}

/// Enrols this device. Creates the archive when none exists; a device already
/// listed is left as it is; any [`OtherDeviceAction::Revoke`] starts a new
/// generation.
#[uniffi::export]
pub fn enrol(
    request: EnrolRequest,
    tokens: Arc<dyn TokenProvider>,
) -> Result<Enrolled, MobileError> {
    let owner = owner(&Zeroizing::new(request.archive_key))?;
    let signer = device(&Zeroizing::new(request.device_secret))?;
    let others = request
        .others
        .iter()
        .map(|o| Ok((device_id(&o.device)?, action(o.action))))
        .collect::<Result<Vec<_>, MobileError>>()?;
    let keys = signer.key_set();
    let e = on_vault(
        &request.vault_url,
        &owner,
        Some(&request.state_dir),
        &tokens,
        request.invite_code.as_deref(),
        |s, m| acts::enrol(s, &owner, &keys, &others, m, inkluse_client::now_ms()),
    )?;
    Ok(Enrolled {
        read_key: e.read_key.to_string(),
        device_id: hex_encode(&e.device_id),
        directory_version: e.directory_version,
        generation: e.generation,
    })
}

/// A read key for the current generation. Signs nothing.
#[uniffi::export]
pub fn issue_read_key(
    vault_url: String,
    archive_key: String,
    state_dir: String,
    tokens: Arc<dyn TokenProvider>,
) -> Result<String, MobileError> {
    let owner = owner(&Zeroizing::new(archive_key))?;
    let i = on_vault(
        &vault_url,
        &owner,
        Some(&state_dir),
        &tokens,
        None,
        |s, m| acts::issue_read_key(s, &owner, m, inkluse_client::now_ms()),
    )?;
    Ok(i.read_key.to_string())
}

/// Starts a new generation and returns its read key.
#[uniffi::export]
pub fn rotate(
    vault_url: String,
    archive_key: String,
    state_dir: String,
    tokens: Arc<dyn TokenProvider>,
) -> Result<String, MobileError> {
    let owner = owner(&Zeroizing::new(archive_key))?;
    let i = on_vault(
        &vault_url,
        &owner,
        Some(&state_dir),
        &tokens,
        None,
        |s, m| acts::rotate(s, &owner, m, inkluse_client::now_ms()),
    )?;
    Ok(i.read_key.to_string())
}

/// Stops watching or revokes another device. A revocation starts a new
/// generation; its read key comes from [`issue_read_key`].
#[uniffi::export]
pub fn retire(
    vault_url: String,
    archive_key: String,
    state_dir: String,
    device: String,
    action: OtherDeviceAction,
    tokens: Arc<dyn TokenProvider>,
) -> Result<ArchiveState, MobileError> {
    let owner = owner(&Zeroizing::new(archive_key))?;
    let id = device_id(&device)?;
    on_vault(
        &vault_url,
        &owner,
        Some(&state_dir),
        &tokens,
        None,
        |s, m| {
            acts::retire(
                s,
                &owner,
                &id,
                self::action(action),
                m,
                inkluse_client::now_ms(),
            )
        },
    )
    .map(state)
}
