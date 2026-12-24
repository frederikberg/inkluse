//! The owner's acts on one archive key (spec/format.md §3, §9): what the
//! phone's setup and key screens and the command line's owner commands
//! share. Every act takes the archive key as an [`Owner`], which wipes it
//! when dropped, builds on the newest directory version it verifies, and
//! refuses one below the acting client's [`Memory`].
//!
//! - [`look`]: the archive as it stands, for a screen or `device list`;
//! - [`create`]: a new archive with no device (`init` without enrolling);
//! - [`enrol`]: this device into the archive, creating the archive when
//!   there is none, with an answer for each other device;
//! - [`issue_read_key`], [`rotate`], [`retire`].
//!
//! Where the archive lives is a [`Place`]: the vault ([`HttpStore`]) or a
//! folder vault ([`FolderStore`]).

use inkluse_core::directory::VerifiedDirectory;
use inkluse_core::keys::{ArchiveKey, DeviceId, KeySet, OwnerAnchor, TenantId, tenant_id};
use inkluse_core::primitives::os_random;
use inkluse_core::proto;
use inkluse_core::record::{Kind, Position, Record};
use inkluse_core::sig::Signer;
use inkluse_core::statement::{self, pin_of, sign_statement};
use inkluse_core::text::{TextKind, decode, encode, hex_encode};
use prost::Message;
use zeroize::Zeroizing;

use crate::directory::{current_version, fetch_versions};
use crate::error::{Error, Result};
use crate::status::Memory;
use crate::store::Store;
use crate::store::folder::{FolderStore, decode_statement};
use crate::store::http::HttpStore;

/// How long a claim that creates an archive stays valid.
const CLAIM_VALID_MS: i64 = 3_600_000;

/// The owner: the archive key and what follows from it.
pub struct Owner {
    key: ArchiveKey,
    signer: Signer,
    pub owner_anchor: OwnerAnchor,
    pub tenant: TenantId,
}

/// A fresh archive key in its text form (`inkluse-archive-key-1`).
pub fn new_archive_key() -> Zeroizing<String> {
    let k = ArchiveKey::generate();
    Zeroizing::new(encode(TextKind::ArchiveKey, k.as_bytes()).expect("64 bytes"))
}

/// Whether two archive key texts hold the same key, compared in constant
/// time over the decoded bytes; text that does not decode is never equal.
pub fn same_archive_key(a: &str, b: &str) -> bool {
    let (Ok(a), Ok(b)) = (
        decode(TextKind::ArchiveKey, a.trim()),
        decode(TextKind::ArchiveKey, b.trim()),
    ) else {
        return false;
    };
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

impl Owner {
    pub fn new(key: ArchiveKey) -> Self {
        let signer = key.authority().owner_signer();
        let owner_anchor = signer.key_set().owner_anchor();
        Owner {
            key,
            signer,
            owner_anchor,
            tenant: tenant_id(&owner_anchor),
        }
    }

    /// The owner from the archive key's text form; errors name what is wrong
    /// with the text.
    pub fn from_text(text: &str) -> Result<Self> {
        let bytes = decode(TextKind::ArchiveKey, text.trim())?;
        let k: [u8; 64] = bytes
            .as_slice()
            .try_into()
            .expect("64 bytes by the text form");
        Ok(Owner::new(ArchiveKey::from_bytes(k)))
    }

    pub fn keys(&self) -> KeySet {
        self.signer.key_set()
    }

    /// The owner anchor's text form (`inkluse-anchor-1`).
    pub fn anchor_text(&self) -> String {
        encode(TextKind::OwnerAnchor, &self.owner_anchor).expect("64 bytes")
    }

    /// `claim/main` version 0, which creates the tenant at `vault` for the
    /// sign-in `(issuer, subject)`.
    pub fn claim(&self, vault: &str, issuer: &str, subject: &str, now_ms: i64) -> Result<Vec<u8>> {
        let body = proto::Claim {
            vault: vault.to_owned(),
            oidc_issuer: issuer.to_owned(),
            oidc_subject: subject.to_owned(),
            not_after_ms: now_ms + CLAIM_VALID_MS,
            nonce: os_random::<16>().to_vec().into(),
        };
        Ok(self
            .sign(statement::CLAIM, "main", 0, body.encode_to_vec())?
            .encode_to_vec())
    }

    fn sign(
        &self,
        class: &str,
        name: &str,
        version: u64,
        body: Vec<u8>,
    ) -> Result<proto::Statement> {
        Ok(sign_statement(
            &self.signer,
            &self.tenant,
            class,
            name,
            version,
            body,
            false,
        )?)
    }

    /// A read key for every generation `directory` lists, with it as the
    /// floor; `vault` is empty for a folder vault.
    pub fn read_key(
        &self,
        directory: &VerifiedDirectory,
        vault: &str,
        now_ms: i64,
    ) -> Result<Zeroizing<String>> {
        let mut generations: Vec<u32> = directory.generations.iter().map(|(g, _)| *g).collect();
        generations.sort_unstable();
        let keys = generations
            .iter()
            .map(|g| {
                Ok(proto::GenerationKey {
                    generation: *g,
                    reader_key: self.key.reader_key(*g)?.as_bytes().to_vec().into(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let message = proto::ReadKey {
            owner_anchor: self.owner_anchor.to_vec().into(),
            vault: vault.to_owned(),
            keys,
            floor: Some(directory.pin.to_proto()),
            issued_at_ms: now_ms,
        };
        let payload = Zeroizing::new(message.encode_to_vec());
        for k in message.keys {
            inkluse_core::wipe(k.reader_key);
        }
        Ok(Zeroizing::new(encode(TextKind::ReadKey, &payload)?))
    }
}

/// Where an archive lives, for the acts that create it and let a device
/// write to it.
pub trait Place {
    fn store(&self) -> &dyn Store;
    /// The address a read key names: the vault's base URL, empty for a folder.
    fn address(&self) -> String;
    /// Whether the archive exists here (it may still have no directory).
    fn exists(&self) -> Result<bool>;
    /// Creates the archive for `owner`.
    fn create(&self, owner: &Owner, now_ms: i64) -> Result<()>;
    /// Lets the caller write as `device`.
    fn allow_writer(&self, device: &DeviceId) -> Result<()>;
}

impl Place for HttpStore {
    fn store(&self) -> &dyn Store {
        self
    }

    fn address(&self) -> String {
        self.base_url().to_string()
    }

    fn exists(&self) -> Result<bool> {
        HttpStore::exists(self)
    }

    fn create(&self, owner: &Owner, now_ms: i64) -> Result<()> {
        let (issuer, subject) = self.caller_identity()?;
        let claim = owner.claim(self.base_url(), &issuer, &subject, now_ms)?;
        self.create_tenant(&owner.keys(), &claim)
    }

    /// Adds the sign-in as `writer:<device>` unless it holds that role, or
    /// is an admin, who writes as every device the directory lists.
    fn allow_writer(&self, device: &DeviceId) -> Result<()> {
        let (_, subject) = self.caller_identity()?;
        let role = format!("writer:{}", hex_encode(device));
        let members = self.list_members()?;
        if members
            .iter()
            .any(|(s, r)| *s == subject && (*r == role || r == "admin"))
        {
            return Ok(());
        }
        self.add_member(&subject, &role)
    }
}

impl Place for FolderStore {
    fn store(&self) -> &dyn Store {
        self
    }

    fn address(&self) -> String {
        String::new()
    }

    /// A folder vault exists once its layout does.
    fn exists(&self) -> Result<bool> {
        Ok(true)
    }

    fn create(&self, _: &Owner, _: i64) -> Result<()> {
        Ok(())
    }

    /// A folder has no sign-ins.
    fn allow_writer(&self, _: &DeviceId) -> Result<()> {
        Ok(())
    }
}

/// One device of the archive as a screen shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceView {
    pub id: DeviceId,
    pub enrolled_at_ms: i64,
    pub watched: bool,
    pub revoked: bool,
    /// Wall time of its newest checkpoint the vault shows, verified.
    pub last_checkpoint_at_ms: Option<i64>,
    pub last_seal_at_ms: Option<i64>,
    pub last_seal: Option<Position>,
    /// Records after the newest seal, when the stream's head is in the
    /// seal's epoch; `None` where that is not known without reading it.
    pub records_after_last_seal: Option<u32>,
    /// The vault holds records of this device.
    pub has_records: bool,
    /// The writer's own name for itself ("Inkluse for iPhone 0.2.0") from
    /// the open record of its newest epoch, verified; `None` where the vault
    /// serves no such record or its signatures fail.
    pub software: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveState {
    pub exists: bool,
    /// 0 while the archive has no directory.
    pub directory_version: u64,
    /// The active generation; 0 while there is no directory.
    pub generation: u32,
    pub devices: Vec<DeviceView>,
}

/// What to do about another device of the archive. A device still in use
/// needs no action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtherAction {
    /// The device goes out of use: `watched` off; it stays enrolled.
    StopWatching,
    /// The device is lost: revoked at its last valid seal, and a new
    /// generation starts. Refused when the vault shows no valid seal of a
    /// stream it holds records of: that would revoke everything it wrote.
    Revoke,
    /// As [`OtherAction::Revoke`], at exactly the cut the caller showed
    /// the owner (`None`: no valid seal, nothing of it counts); refused when
    /// the vault's newest seal of the device is another.
    RevokeAt(Option<Position>),
}

/// The outcome of an act that ends with a read key.
pub struct Issued {
    pub read_key: Zeroizing<String>,
    pub directory_version: u64,
    pub generation: u32,
}

pub struct Enrolled {
    pub read_key: Zeroizing<String>,
    pub device_id: DeviceId,
    pub directory_version: u64,
    pub generation: u32,
}

/// The newest directory, verified from version 1 and checked against the
/// memory, with its body; `None` when the place lists none.
struct Current {
    dir: VerifiedDirectory,
    body: proto::Directory,
}

fn current(place: &dyn Place, owner: &Owner, memory: &mut Memory) -> Result<Option<Current>> {
    let store = place.store();
    if *store.owner_anchor() != owner.owner_anchor {
        return Err(Error::Protocol(
            "this archive key belongs to another archive".into(),
        ));
    }
    let Some(latest) = current_version(store)? else {
        if let Some(m) = memory.directory() {
            return Err(Error::Alarm(format!(
                "the vault lists no device list; version {} was verified before",
                m.version
            )));
        }
        return Ok(None);
    };
    let chain = fetch_versions(store, &owner.owner_anchor, None, 0, latest)?;
    let dirs: Vec<VerifiedDirectory> = chain.iter().map(|(d, _)| d.clone()).collect();
    if let Some(alarm) = memory.check_chain(&dirs) {
        return Err(Error::Alarm(format!(
            "the vault shows an older or another device list than this device verified: {alarm:?}"
        )));
    }
    let (dir, bytes) = chain.into_iter().last().expect("latest ≥ 1");
    let body = inkluse_core::decode_canonical(
        &decode_statement(&bytes)?.body,
        "directory body is not canonical protobuf",
    )?;
    memory.remember_directory(&dir.pin);
    Ok(Some(Current { dir, body }))
}

/// Signs `body` as the version after `prev`, stores it and remembers it.
fn publish(
    place: &dyn Place,
    owner: &Owner,
    prev: Option<&VerifiedDirectory>,
    mut body: proto::Directory,
    memory: &mut Memory,
    now_ms: i64,
) -> Result<VerifiedDirectory> {
    body.issued_at_ms = now_ms;
    body.prev_hash = prev
        .map(|p| p.pin.body_hash.to_vec())
        .unwrap_or_default()
        .into();
    let version = prev.map_or(1, |p| p.pin.version + 1);
    let st = owner.sign(statement::DIRECTORY, "main", version, body.encode_to_vec())?;
    let next = VerifiedDirectory::verify(&st, &owner.owner_anchor)?;
    if let Some(p) = prev {
        p.check_successor(&next)?;
    }
    place.store().put_statement(&st.encode_to_vec())?;
    memory.remember_directory(&pin_of(&st));
    Ok(next)
}

fn generation(number: u32, active: bool) -> proto::Generation {
    proto::Generation {
        number,
        status: if active {
            proto::GenerationStatus::Active
        } else {
            proto::GenerationStatus::Retired
        } as i32,
    }
}

fn first_body(owner: &Owner) -> proto::Directory {
    proto::Directory {
        owner: Some(owner.keys().to_proto()),
        generations: vec![generation(1, true)],
        devices: Vec::new(),
        issued_at_ms: 0,
        prev_hash: Vec::new().into(),
    }
}

/// Retires every generation and adds the next one, active.
fn next_generation(body: &mut proto::Directory) {
    let next = body.generations.iter().map(|g| g.number).max().unwrap_or(0) + 1;
    for g in &mut body.generations {
        g.status = proto::GenerationStatus::Retired as i32;
    }
    body.generations.push(generation(next, true));
}

fn device_mut<'b>(body: &'b mut proto::Directory, id: &DeviceId) -> Option<&'b mut proto::Device> {
    body.devices
        .iter_mut()
        .find(|d| d.id.as_ref() == id.as_slice())
}

/// The newest verified seal of `entry`'s stream as the place shows it, as a
/// revocation names it; checked against the memory, and against `expected`,
/// the cut the owner was shown, when given. Without one, "no valid seal" is
/// refused for a stream the place holds records of.
fn last_valid_seal(
    place: &dyn Place,
    owner: &Owner,
    entry: &inkluse_core::directory::DeviceEntry,
    memory: &Memory,
    expected: Option<Option<Position>>,
) -> Result<proto::device::RevokedAt> {
    let summary = place.store().tenant_summary()?;
    let stream = summary.streams.iter().find(|s| s.device == entry.id);
    let seal = stream.and_then(|s| s.newest_seal.as_ref());
    let verified = match seal {
        None => None,
        Some(r) => {
            let rec = Record::parse(r)?;
            if rec.header.kind != Kind::Seal
                || rec.header.device != entry.id
                || rec.header.tenant != owner.tenant
            {
                return Err(Error::Protocol(
                    "the vault's newest seal is not this device's".into(),
                ));
            }
            rec.verify_signatures(&entry.keys, false)?;
            Some((rec.header.position(), inkluse_core::record::rh(r)?))
        }
    };
    if let Some(remembered) = memory.seal(&entry.id) {
        if verified.is_none_or(|(p, _)| p < remembered) {
            return Err(Error::Alarm(format!(
                "the vault shows device {}'s last seal below the one this device verified \
                 ({}/{}/{}): a revocation would cut its stream short",
                hex_encode(&entry.id),
                remembered.generation,
                remembered.epoch,
                remembered.seq
            )));
        }
    }
    let at = verified.map(|(p, _)| p);
    match expected {
        Some(e) if e != at => {
            return Err(Error::Alarm(format!(
                "the vault now shows device {}'s last valid seal at {} instead of {}: nothing \
                 was signed",
                hex_encode(&entry.id),
                cut_text(at),
                cut_text(e)
            )));
        }
        None if at.is_none() && stream.is_some_and(|s| s.head.is_some()) => {
            return Err(Error::Alarm(format!(
                "the vault holds records of device {} but shows no valid seal of it: revoking it \
                 now would drop everything it ever archived from every copy. Nothing was signed. \
                 If that is meant, revoke it on a computer with `inkluse device retire {} --lost \
                 --no-valid-seal`",
                hex_encode(&entry.id),
                hex_encode(&entry.id)
            )));
        }
        _ => {}
    }
    Ok(match verified {
        None => proto::device::RevokedAt::NoValidSeal(true),
        Some((p, rh)) => proto::device::RevokedAt::LastValidSeal(proto::RecordRef {
            r#gen: p.generation,
            epoch: p.epoch,
            seq: p.seq,
            record_hash: rh.to_vec().into(),
        }),
    })
}

/// Applies the answers about other devices to `body`; returns whether a
/// revocation was among them.
fn apply_actions(
    place: &dyn Place,
    owner: &Owner,
    dir: &VerifiedDirectory,
    body: &mut proto::Directory,
    actions: &[(DeviceId, OtherAction)],
    memory: &Memory,
) -> Result<bool> {
    let mut revoked = false;
    for (id, action) in actions {
        let entry = dir.device(id).ok_or_else(|| {
            Error::Protocol(format!(
                "device {} is not in the device list",
                hex_encode(id)
            ))
        })?;
        if entry.revoked.is_some() {
            continue;
        }
        match action {
            OtherAction::StopWatching => {
                device_mut(body, id).expect("listed").watched = false;
            }
            OtherAction::Revoke | OtherAction::RevokeAt(_) => {
                let expected = match action {
                    OtherAction::RevokeAt(e) => Some(*e),
                    _ => None,
                };
                let at = last_valid_seal(place, owner, entry, memory, expected)?;
                let d = device_mut(body, id).expect("listed");
                d.status = proto::DeviceStatus::Revoked as i32;
                d.revoked_at = Some(at);
                revoked = true;
            }
        }
    }
    if revoked {
        next_generation(body);
    }
    Ok(revoked)
}

fn cut_text(at: Option<Position>) -> String {
    match at {
        Some(p) => format!("{}/{}/{}", p.generation, p.epoch, p.seq),
        None => "none".into(),
    }
}

fn issued(
    owner: &Owner,
    place: &dyn Place,
    dir: &VerifiedDirectory,
    now_ms: i64,
) -> Result<Issued> {
    Ok(Issued {
        read_key: owner.read_key(dir, &place.address(), now_ms)?,
        directory_version: dir.pin.version,
        generation: dir.active_generation(),
    })
}

/// The archive as the place shows it, verified; the memory learns the
/// newest directory and each device's newest seal.
pub fn look(place: &dyn Place, owner: &Owner, memory: &mut Memory) -> Result<ArchiveState> {
    if !place.exists()? {
        return Ok(ArchiveState {
            exists: false,
            directory_version: 0,
            generation: 0,
            devices: Vec::new(),
        });
    }
    let Some(cur) = current(place, owner, memory)? else {
        return Ok(ArchiveState {
            exists: true,
            directory_version: 0,
            generation: 0,
            devices: Vec::new(),
        });
    };
    let summary = place.store().tenant_summary()?;
    let mut devices = Vec::new();
    for d in &cur.dir.devices {
        let stream = summary.streams.iter().find(|s| s.device == d.id);
        let verified = |r: Option<&Vec<u8>>, kind: Kind| -> Option<(Position, i64)> {
            let rec = Record::parse(r?).ok()?;
            (rec.header.kind == kind
                && rec.header.device == d.id
                && rec.header.tenant == owner.tenant)
                .then_some(())?;
            rec.verify_signatures(&d.keys, kind == Kind::Mark).ok()?;
            Some((
                rec.header.position(),
                rec.checkpoint_msg().ok()?.wall_time_ms,
            ))
        };
        let mark = verified(stream.and_then(|s| s.newest_mark.as_ref()), Kind::Mark);
        let seal = verified(stream.and_then(|s| s.newest_seal.as_ref()), Kind::Seal);
        let newest = [mark, seal].into_iter().flatten().max_by_key(|(p, _)| *p);
        let head = stream.and_then(|s| s.head);
        let records_after_last_seal = match (seal, head) {
            (Some((p, _)), Some(h)) if (h.generation, h.epoch) == (p.generation, p.epoch) => {
                h.next_seq.checked_sub(p.seq + 1)
            }
            _ => None,
        };
        let software = stream
            .and_then(|s| s.newest_open.as_ref())
            .and_then(|r| {
                let rec = Record::parse(r).ok()?;
                (rec.header.kind == Kind::Open
                    && rec.header.device == d.id
                    && rec.header.tenant == owner.tenant)
                    .then_some(())?;
                rec.verify_signatures(&d.keys, false).ok()?;
                Some(rec.open_msg().ok()?.raw.software)
            })
            .filter(|s| !s.is_empty());
        if let Some((p, _)) = seal {
            memory.remember_seal(&d.id, p);
        }
        devices.push(DeviceView {
            id: d.id,
            enrolled_at_ms: d.enrolled_at_ms,
            watched: d.watched,
            revoked: d.revoked.is_some(),
            last_checkpoint_at_ms: newest.map(|(_, t)| t),
            last_seal_at_ms: seal.map(|(_, t)| t),
            last_seal: seal.map(|(p, _)| p),
            records_after_last_seal,
            has_records: head.is_some(),
            software,
        });
    }
    Ok(ArchiveState {
        exists: true,
        directory_version: cur.dir.pin.version,
        generation: cur.dir.active_generation(),
        devices,
    })
}

/// Creates the archive with directory version 1 and no device, and returns
/// its read key. An archive that exists with no directory gets it; one
/// with a directory is left as it is and its read key returned.
pub fn create(
    place: &dyn Place,
    owner: &Owner,
    memory: &mut Memory,
    now_ms: i64,
) -> Result<Issued> {
    if !place.exists()? {
        place.create(owner, now_ms)?;
    }
    let dir = match current(place, owner, memory)? {
        Some(cur) => cur.dir,
        None => publish(place, owner, None, first_body(owner), memory, now_ms)?,
    };
    issued(owner, place, &dir, now_ms)
}

/// Enrols the device with `device` keys: creates the archive when there is
/// none, lists the device unless it is listed already (then it is left as
/// it is), applies `others`, lets the caller write as the device, and
/// returns a read key. Any [`OtherAction::Revoke`] starts a new generation.
/// Repeated with the same arguments, it signs nothing new.
pub fn enrol(
    place: &dyn Place,
    owner: &Owner,
    device: &KeySet,
    others: &[(DeviceId, OtherAction)],
    memory: &mut Memory,
    now_ms: i64,
) -> Result<Enrolled> {
    let id = device.device_id();
    if others.iter().any(|(d, _)| *d == id) {
        return Err(Error::Protocol(
            "an answer names the device being enrolled".into(),
        ));
    }
    if !place.exists()? {
        place.create(owner, now_ms)?;
    }
    let (prev, mut body) = match current(place, owner, memory)? {
        Some(cur) => (Some(cur.dir), cur.body),
        None => (None, first_body(owner)),
    };
    let original = body.clone();
    match prev.as_ref().and_then(|d| d.device(&id)) {
        Some(e) if e.revoked.is_some() => {
            return Err(Error::WriterStopped("this device is revoked".into()));
        }
        Some(_) => {}
        None => body.devices.push(proto::Device {
            id: id.to_vec().into(),
            role: proto::Role::Importer as i32,
            keys: Some(device.to_proto()),
            watched: true,
            status: proto::DeviceStatus::Active as i32,
            revoked_at: None,
            enrolled_at_ms: now_ms,
        }),
    }
    if let Some(dir) = &prev {
        apply_actions(place, owner, dir, &mut body, others, memory)?;
    } else if !others.is_empty() {
        return Err(Error::Protocol(
            "a new archive lists no other device".into(),
        ));
    }
    let dir = match prev {
        Some(dir) if body == original => dir,
        prev => publish(place, owner, prev.as_ref(), body, memory, now_ms)?,
    };
    place.allow_writer(&id)?;
    let i = issued(owner, place, &dir, now_ms)?;
    Ok(Enrolled {
        read_key: i.read_key,
        device_id: id,
        directory_version: i.directory_version,
        generation: i.generation,
    })
}

/// A read key for every generation of the archive; signs nothing.
pub fn issue_read_key(
    place: &dyn Place,
    owner: &Owner,
    memory: &mut Memory,
    now_ms: i64,
) -> Result<Issued> {
    let cur = current(place, owner, memory)?
        .ok_or_else(|| Error::Protocol("the archive has no device list yet".into()))?;
    issued(owner, place, &cur.dir, now_ms)
}

/// Starts a new generation and returns the read key that holds it. A read
/// key issued before cannot read what is written from now on.
pub fn rotate(
    place: &dyn Place,
    owner: &Owner,
    memory: &mut Memory,
    now_ms: i64,
) -> Result<Issued> {
    let cur = current(place, owner, memory)?
        .ok_or_else(|| Error::Protocol("the archive has no device list yet".into()))?;
    let mut body = cur.body;
    next_generation(&mut body);
    let dir = publish(place, owner, Some(&cur.dir), body, memory, now_ms)?;
    issued(owner, place, &dir, now_ms)
}

/// Retires `device`: not watched any more, or revoked at its last valid
/// seal with a new generation. Returns the archive as it stands then; a
/// revocation's new read key comes from [`issue_read_key`].
pub fn retire(
    place: &dyn Place,
    owner: &Owner,
    device: &DeviceId,
    action: OtherAction,
    memory: &mut Memory,
    now_ms: i64,
) -> Result<ArchiveState> {
    let cur = current(place, owner, memory)?
        .ok_or_else(|| Error::Protocol("the archive has no device list yet".into()))?;
    let mut body = cur.body.clone();
    apply_actions(
        place,
        owner,
        &cur.dir,
        &mut body,
        &[(*device, action)],
        memory,
    )?;
    if body != cur.body {
        publish(place, owner, Some(&cur.dir), body, memory, now_ms)?;
    }
    look(place, owner, memory)
}
