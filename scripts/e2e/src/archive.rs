//! What an archive holds, described the way two archives of one history can
//! be compared whichever devices wrote them: the identities of its
//! observations and Signal's plaintext hashes of its media.

use std::collections::{BTreeMap, BTreeSet};

use inkluse_client::read_key::ReadKey;
use inkluse_client::reader::{
    Consumer, ConsumerError, EntryContent, Reader, ReaderConfig, VerifiedEntry, VerifiedRedaction,
};
use inkluse_client::store::Store;
use inkluse_core::keys::DeviceId;
use inkluse_core::proto;
use inkluse_core::record::Position;
use inkluse_core::text::hex_encode;
use prost::Message;
use serde_json::json;

use crate::{Result, SETTINGS};

/// The archive `store` holds, verified and opened with `read_key`.
pub fn describe(store: &dyn Store, read_key: &str) -> Result<serde_json::Value> {
    let rk = ReadKey::from_text(read_key)?;
    let mut reader = Reader::new(
        ReaderConfig {
            owner_anchor: rk.owner_anchor,
            keys: rk.keys,
            floor: rk.floor,
            page_size: 500,
        },
        None,
    )?;
    let mut held = Held::default();
    let config = inkluse_import::Config::parse(SETTINGS)?;
    let report = reader.sync(
        store,
        &mut held,
        &config.thresholds(),
        inkluse_client::now_ms(),
    )?;
    let mut identities = BTreeSet::new();
    let mut media = BTreeSet::new();
    let mut devices: BTreeMap<String, u64> = BTreeMap::new();
    for ((device, _), item) in &held.items {
        *devices.entry(hex_encode(device)).or_default() += 1;
        match item {
            Item::Identity(i) => identities.insert(i.clone()),
            Item::Media(m) => media.insert(m.clone()),
        };
    }
    Ok(json!({
        "identities": identities,
        "media": media,
        "entries_by_device": devices,
        "retracted": held.retracted,
        "findings": report.findings.len(),
    }))
}

enum Item {
    /// Lowercase hex of an observation's identity.
    Identity(String),
    /// Lowercase hex of a media entry's plaintext hash.
    Media(String),
}

/// The entries that count, by where they stand: a revocation's cut and a
/// redaction take theirs away.
#[derive(Default)]
struct Held {
    items: BTreeMap<(DeviceId, Position), Item>,
    retracted: u64,
}

impl Consumer for Held {
    fn entry(&mut self, e: &VerifiedEntry<'_>) -> std::result::Result<(), ConsumerError> {
        let EntryContent::Opened(bytes) = e.content else {
            return Err("an entry did not open".into());
        };
        let item = match proto::Entry::decode(bytes)?.kind {
            Some(proto::entry::Kind::Observation(o)) => Item::Identity(hex_encode(&o.identity)),
            Some(proto::entry::Kind::Media(m)) => Item::Media(hex_encode(&m.signal_plaintext_hash)),
            Some(proto::entry::Kind::ImportReport(_)) => return Ok(()),
            None => return Err("an empty entry".into()),
        };
        self.items.insert((e.device, e.position), item);
        Ok(())
    }
    fn sealed(&mut self, _: &DeviceId, _: Position) -> std::result::Result<(), ConsumerError> {
        Ok(())
    }
    fn redaction(&mut self, r: &VerifiedRedaction) -> std::result::Result<(), ConsumerError> {
        for (device, position, _) in &r.targets {
            self.items.remove(&(*device, *position));
        }
        Ok(())
    }
    fn retract(
        &mut self,
        device: &DeviceId,
        after: Option<Position>,
    ) -> std::result::Result<(), ConsumerError> {
        let before = self.items.len();
        self.items
            .retain(|(d, p), _| d != device || after.is_some_and(|a| *p <= a));
        self.retracted += (before - self.items.len()) as u64;
        Ok(())
    }
    fn commit(&mut self, _: &[u8]) -> std::result::Result<(), ConsumerError> {
        Ok(())
    }
}
