//! Reaching the archive: a vault over HTTP, signed in with OIDC or a machine
//! token, or a folder vault; and the keys that open it.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use inkluse_client::owner::{Owner, Place as ArchivePlace};
use inkluse_client::read_key::ReadKey;
use inkluse_client::status::{Memory, StatusConfig};
use inkluse_client::store::Store;
use inkluse_client::store::folder::{FolderMode, FolderStore};
use inkluse_client::store::http::{HttpStore, TokenProvider};
use inkluse_core::keys::OwnerAnchor;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::{Config, expand};
use crate::fail::{Code, Fail, Result};
use crate::secret::{Place, prompt};

/// Where the archive is.
pub enum Location {
    Http(String),
    Folder(PathBuf),
}

impl Location {
    pub fn parse(vault: &str) -> Result<Self> {
        if let Some(rest) = vault.strip_prefix("http://") {
            let host = rest.split(['/', ':']).next().unwrap_or("");
            if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
                return Err(Fail::usage(format!(
                    "the vault {vault} is plain http: only a vault on this machine may be reached \
                     without TLS; use https://"
                )));
            }
            return Ok(Location::Http(vault.trim_end_matches('/').to_owned()));
        }
        if vault.starts_with("https://") {
            return Ok(Location::Http(vault.trim_end_matches('/').to_owned()));
        }
        if vault.contains("://") {
            return Err(Fail::usage(format!(
                "the vault {vault} is neither https:// nor a folder"
            )));
        }
        Ok(Location::Folder(expand(vault)))
    }

    /// What a read key names for this location: the base URL, empty for a
    /// folder.
    pub fn address(&self) -> String {
        match self {
            Location::Http(u) => u.clone(),
            Location::Folder(_) => String::new(),
        }
    }
}

/// The configured vault.
pub fn location(cfg: &Config) -> Result<Location> {
    match &cfg.vault {
        Some(v) => Location::parse(v),
        None => Err(Fail::not_configured()),
    }
}

/// The vault of the read key's archive: the configured one, else the one
/// the read key names.
pub fn location_for(cfg: &Config, rk: &ReadKey) -> Result<Location> {
    match (&cfg.vault, rk.vault.as_str()) {
        (Some(v), _) => Location::parse(v),
        (None, "") => Err(Fail::usage(
            "the read key names no vault (its archive is a folder vault): set `vault` to the folder",
        )),
        (None, v) => Location::parse(v),
    }
}

pub fn http(cfg: &Config, url: &str, oa: &OwnerAnchor) -> Result<HttpStore> {
    Ok(HttpStore::new(
        url,
        *oa,
        Box::new(Tokens::new(cfg, url)?),
        cfg.timeout,
    ))
}

pub fn folder(dir: &Path, oa: &OwnerAnchor) -> Result<FolderStore> {
    let store = FolderStore::open(dir, FolderMode::Vault)
        .map_err(|e| Fail::error(format!("the folder vault {}: {e}", dir.display())))?;
    if store.owner_anchor() != oa {
        return Err(Fail::error(format!(
            "the folder vault {} holds another archive",
            dir.display()
        )));
    }
    Ok(store)
}

/// The store of the archive anchored at `oa`.
pub fn open(cfg: &Config, loc: &Location, oa: &OwnerAnchor) -> Result<Box<dyn Store>> {
    Ok(match loc {
        Location::Http(url) => Box::new(http(cfg, url, oa)?),
        Location::Folder(dir) => Box::new(folder(dir, oa)?),
    })
}

/// Where the owner's acts work: the vault, or a folder vault that `create`
/// makes if it does not exist yet.
pub fn place(
    cfg: &Config,
    loc: &Location,
    oa: &OwnerAnchor,
    create: bool,
    invite: Option<&str>,
) -> Result<Box<dyn ArchivePlace>> {
    Ok(match loc {
        Location::Http(url) => {
            let store = http(cfg, url, oa)?;
            Box::new(match invite {
                Some(code) => store.with_invite(code),
                None => store,
            })
        }
        Location::Folder(dir) if create => Box::new(
            FolderStore::create(dir, oa, FolderMode::Vault)
                .map_err(|e| Fail::error(format!("the folder vault {}: {e}", dir.display())))?,
        ),
        Location::Folder(dir) => Box::new(folder(dir, oa)?),
    })
}

/// The configured anchor: what a keyless command needs besides the vault.
pub fn anchor(cfg: &Config) -> Result<OwnerAnchor> {
    let text = cfg.anchor.as_deref().ok_or_else(Fail::not_configured)?;
    StatusConfig::anchor_from_text(text).map_err(|e| {
        Fail::usage(format!(
            "the configured anchor does not read ({e}): expected inkluse-anchor-1.…"
        ))
    })
}

/// The memory of what this computer verified of the archive at `oa`.
pub fn memory(cfg: &Config, oa: &OwnerAnchor) -> Result<Memory> {
    Ok(Memory::load(&cfg.memory_path(), oa)?)
}

pub fn save_memory(cfg: &Config, m: &Memory) -> Result<()> {
    Ok(m.save(&cfg.memory_path())?)
}

/// The read key's text, from `read_key_from`. A key command that fails
/// means the key is locked, and says so in one line a caller can act on.
pub fn read_key_text(cfg: &Config) -> Result<Zeroizing<String>> {
    let spec = cfg.read_key_from.as_deref().ok_or_else(|| {
        Fail::usage("set `read_key_from` in the configuration or pass --read-key-from")
    })?;
    Place::parse(spec, "read_key_from")?
        .read("the read key")
        .map_err(|f| match f.code {
            Code::Locked => Fail::new(
                Code::Locked,
                format!("The read key is locked. Ask for it ({}).", f.message),
            ),
            _ => f,
        })
}

/// The read key, from `read_key_from`.
pub fn read_key(cfg: &Config) -> Result<ReadKey> {
    parse_read_key(&read_key_text(cfg)?)
}

pub fn parse_read_key(text: &str) -> Result<ReadKey> {
    ReadKey::from_text(text).map_err(|e| {
        Fail::usage(format!(
            "the read key does not read ({e}): expected inkluse-read-key-1.…"
        ))
    })
}

/// The archive key, from `archive_key_from` or the terminal.
pub fn owner(cfg: &Config) -> Result<(Owner, Zeroizing<String>)> {
    let text = match &cfg.archive_key_from {
        Some(spec) => Place::parse(spec, "archive_key_from")?.read("the archive key")?,
        None => prompt("Archive key (inkluse-archive-key-1.…)").map_err(|f| {
            Fail::new(
                f.code,
                format!(
                    "{}; set `archive_key_from` or pass --archive-key-from to name where the \
                     archive key comes from",
                    f.message
                ),
            )
        })?,
    };
    let owner = Owner::from_text(&text).map_err(|e| {
        Fail::usage(format!(
            "the archive key does not read ({e}): expected inkluse-archive-key-1.…"
        ))
    })?;
    Ok((owner, text))
}

/// A sign-in `inkluse login` keeps, readable by its owner only.
#[derive(Serialize, Deserialize)]
pub struct SignIn {
    pub vault: String,
    pub issuer: String,
    pub client_id: String,
    pub token_endpoint: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at_ms: i64,
}

pub fn sign_in_path(cfg: &Config) -> PathBuf {
    cfg.state_dir.join("sign-in.json")
}

/// Writes a file readable by its owner only, atomically, in a directory
/// created for the owner only.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = path.parent().expect("a file path");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| Fail::io(dir.display(), e))?;
    let tmp = path.with_extension(format!(
        "tmp-{}",
        inkluse_core::text::hex_encode(&inkluse_core::primitives::os_random::<6>())
    ));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(bytes).and_then(|_| f.sync_all()))
        .and_then(|_| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.map_err(|e| Fail::io(path.display(), e))
}

/// Tokens for a vault: the configured machine token, else the sign-in,
/// refreshed when it is about to expire.
pub struct Tokens {
    fixed: Option<Zeroizing<String>>,
    path: PathBuf,
    vault: String,
    timeout: std::time::Duration,
    current: Mutex<Option<SignIn>>,
}

impl Tokens {
    pub fn new(cfg: &Config, vault: &str) -> Result<Self> {
        let fixed = match &cfg.token_from {
            Some(spec) => Some(Place::parse(spec, "token_from")?.read("the token")?),
            None => None,
        };
        Ok(Tokens {
            fixed,
            path: sign_in_path(cfg),
            vault: vault.to_owned(),
            timeout: cfg.timeout,
            current: Mutex::new(None),
        })
    }

    fn signed_in(&self) -> inkluse_client::Result<String> {
        let not = |why: String| inkluse_client::Error::NotSignedIn(why);
        let mut current = self.current.lock().expect("not poisoned");
        if current.is_none() {
            let bytes = std::fs::read(&self.path)
                .map_err(|_| not("no sign-in is kept on this machine".into()))?;
            let s: SignIn = serde_json::from_slice(&bytes).map_err(|e| {
                not(format!(
                    "the sign-in in {} does not read: {e}",
                    self.path.display()
                ))
            })?;
            if s.vault != self.vault {
                return Err(not(format!(
                    "the sign-in on this machine is for {}, not {}",
                    s.vault, self.vault
                )));
            }
            *current = Some(s);
        }
        let s = current.as_mut().expect("loaded");
        if s.expires_at_ms - 60_000 > inkluse_client::now_ms() {
            return Ok(s.access_token.clone());
        }
        let Some(refresh) = s.refresh_token.clone() else {
            return Err(not("the sign-in expired".into()));
        };
        let t = crate::login::token_request(
            &s.token_endpoint,
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &refresh),
                ("client_id", &s.client_id),
            ],
            self.timeout,
        )
        .map_err(|f| not(format!("the sign-in could not be refreshed: {f}")))?;
        s.access_token = t.access_token;
        if t.refresh_token.is_some() {
            s.refresh_token = t.refresh_token;
        }
        s.expires_at_ms = t.expires_at_ms;
        write_private(&self.path, &serde_json::to_vec(&*s).expect("serializable"))
            .map_err(|f| inkluse_client::Error::Transport(f.message))?;
        Ok(s.access_token.clone())
    }
}

impl TokenProvider for Tokens {
    fn token(&self) -> inkluse_client::Result<String> {
        match &self.fixed {
            Some(t) => Ok(t.to_string()),
            None => self.signed_in(),
        }
    }
}
