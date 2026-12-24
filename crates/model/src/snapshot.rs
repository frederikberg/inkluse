//! What the backup-local numbers of one snapshot stand for. The importer
//! walks a snapshot once with [`SnapshotBuilder`] and then observes each
//! frame against the resulting [`Snapshot`].

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::{DefaultHasher, Hash, Hasher};

use inkluse_core::proto::stable_id::Id;
use inkluse_core::proto::{LocalRefKind, RawKind, StableId};
use prost::Message;
use prost::bytes::Bytes;

use crate::signal::{self, recipient};
use crate::wire::{self, Value};
use crate::{Error, stable, walker};

/// A local number known once, or more than once (then nothing resolves it).
#[derive(Debug, Clone)]
enum Slot<T> {
    One(T),
    Ambiguous,
}

fn insert<T>(map: &mut HashMap<u64, Slot<T>>, id: u64, v: T) {
    map.entry(id)
        .and_modify(|s| *s = Slot::Ambiguous)
        .or_insert(Slot::One(v));
}

/// A hash that tells values apart within one run of the program.
fn hash64(v: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

/// What the chat items of one message share, as a hash: chat and author by
/// their local numbers, and the original's sent time (the oldest revision's
/// `dateSent`, else its own), as the projection reads them. `None` for a
/// frame that holds no chat item.
fn chat_item_key(frame: &[u8]) -> Option<u64> {
    let item = wire::parse(frame)
        .ok()?
        .into_iter()
        .filter(|f| f.number == 4)
        .find_map(|f| match f.value {
            Value::Len(b) => Some(b),
            _ => None,
        })?;
    let varint = |fields: &[wire::Field<'_>], n: u32| {
        fields
            .iter()
            .rev()
            .filter(|f| f.number == n)
            .find_map(|f| match f.value {
                Value::Varint(v) => Some(v),
                _ => None,
            })
            .unwrap_or(0)
    };
    let fields = wire::parse(item).ok()?;
    let first_revision = fields.iter().find_map(|f| match (f.number, f.value) {
        (6, Value::Len(b)) => Some(b),
        _ => None,
    });
    let sent = match first_revision {
        Some(r) => varint(&wire::parse(r).ok()?, 3),
        None => varint(&fields, 3),
    };
    Some(hash64((varint(&fields, 1), varint(&fields, 2), sent)))
}

/// Resolves the local numbers of one snapshot to stable identifiers, and
/// numbers the chat items that share a message's key.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    recipients: HashMap<u64, Slot<StableId>>,
    chats: HashMap<u64, Slot<StableId>>,
    colors: HashMap<u64, Slot<StableId>>,
    /// For each key several chat items share, their frames' hashes in
    /// backup order, each once.
    repeats: HashMap<u64, Vec<u64>>,
}

impl Snapshot {
    pub fn resolve(&self, kind: LocalRefKind, local_id: u64) -> Result<&StableId, Error> {
        let map = match kind {
            LocalRefKind::Recipient => &self.recipients,
            LocalRefKind::Chat => &self.chats,
            LocalRefKind::CustomColor => &self.colors,
            LocalRefKind::Unspecified => return Err(Error::UnresolvedRef { kind, local_id }),
        };
        match map.get(&local_id) {
            Some(Slot::One(s)) => Ok(s),
            Some(Slot::Ambiguous) => Err(Error::AmbiguousRef { kind, local_id }),
            None => Err(Error::UnresolvedRef { kind, local_id }),
        }
    }

    /// The number of the chat item in `frame` among the chat items of this
    /// snapshot that share its chat, author and sent time, in backup order:
    /// 0 for the first and for one alone (spec/field-table.md, Messages at
    /// one sent time). 0 for a frame of anything else.
    pub fn message_ordinal(&self, frame: &[u8]) -> u32 {
        if self.repeats.is_empty() {
            return 0;
        }
        let Some(frames) = chat_item_key(frame).and_then(|k| self.repeats.get(&k)) else {
            return 0;
        };
        let h = hash64(frame);
        frames.iter().position(|f| *f == h).unwrap_or(0) as u32
    }
}

/// The identifiers a recipient frame carries, in the order a recipient never
/// seen before takes them: account id, PNI, phone number, username. Groups,
/// lists, call links and the markers have exactly one.
pub fn candidates(r: &signal::Recipient) -> Vec<StableId> {
    use recipient::Destination;
    let bytes16 = |b: &Option<Vec<u8>>| {
        b.as_ref()
            .filter(|b| b.len() == 16)
            .map(|b| Bytes::copy_from_slice(b))
    };
    match &r.destination {
        Some(Destination::Contact(c)) => {
            let mut out = Vec::new();
            if let Some(aci) = bytes16(&c.aci) {
                out.push(stable::of(Id::Aci(aci)));
            }
            if let Some(pni) = bytes16(&c.pni) {
                out.push(stable::of(Id::Pni(pni)));
            }
            if let Some(e) = c.e164 {
                out.push(stable::e164(e));
            }
            if let Some(u) = c.username.as_ref().filter(|u| !u.is_empty()) {
                out.push(stable::of(Id::Username(u.clone())));
            }
            out
        }
        Some(Destination::Group(g)) if !g.master_key.is_empty() => {
            vec![stable::group(&g.master_key)]
        }
        Some(Destination::DistributionList(d)) if !d.distribution_id.is_empty() => {
            vec![stable::of(Id::DistributionList(Bytes::copy_from_slice(
                &d.distribution_id,
            )))]
        }
        Some(Destination::CallLink(c)) if !c.root_key.is_empty() => {
            vec![stable::call_link(&c.root_key)]
        }
        Some(Destination::Self_(_)) => vec![stable::of(Id::Self_(true))],
        Some(Destination::ReleaseNotes(_)) => vec![stable::of(Id::ReleaseNotes(true))],
        Some(Destination::DeletedContact(_)) => vec![stable::of(Id::DeletedContact(true))],
        _ => vec![],
    }
}

/// Collects recipients, chats and custom chat colors of one snapshot, and
/// which chat items share a message's key.
#[derive(Debug, Default)]
pub struct SnapshotBuilder {
    recipients: HashMap<u64, Slot<Vec<StableId>>>,
    chats: HashMap<u64, Slot<u64>>,
    colors: HashMap<u64, Slot<StableId>>,
    /// The first chat item's frame hash, by key.
    items: HashMap<u64, u64>,
    repeats: HashMap<u64, Vec<u64>>,
}

impl SnapshotBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// One `Frame` of the snapshot, as read from the backup (not stripped),
    /// in backup order. Recipients, chats and the account's custom colors
    /// are read, and of a chat item its chat, author and sent time; a frame
    /// of another kind is not decoded here.
    pub fn add_frame(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if let Some(key) = chat_item_key(bytes) {
            let h = hash64(bytes);
            match self.items.entry(key) {
                Entry::Vacant(v) => {
                    v.insert(h);
                }
                Entry::Occupied(first) if *first.get() != h => {
                    let frames = self
                        .repeats
                        .entry(key)
                        .or_insert_with(|| vec![*first.get()]);
                    if !frames.contains(&h) {
                        frames.push(h);
                    }
                }
                Entry::Occupied(_) => {}
            }
        }
        let clean = walker::decodable(RawKind::BackupFrame, bytes)?;
        let fields = wire::parse(&clean).map_err(|error| Error::Wire {
            at: "Frame".to_owned(),
            error,
        })?;
        let mut account = false;
        for f in fields {
            let Value::Len(content) = f.value else {
                continue;
            };
            match f.number {
                2 => {
                    let r = signal::Recipient::decode(content)
                        .map_err(|_| Error::Decode("Recipient"))?;
                    insert(&mut self.recipients, r.id, candidates(&r));
                }
                3 => {
                    let c = signal::Chat::decode(content).map_err(|_| Error::Decode("Chat"))?;
                    insert(&mut self.chats, c.id, c.recipient_id);
                }
                1 => account = true,
                _ => {}
            }
        }
        if account {
            for (id, color) in custom_colors(bytes)? {
                insert(&mut self.colors, id, color);
            }
        }
        Ok(())
    }

    /// `known` answers, for a recipient's identifiers in order, the stable
    /// identifier under which the importer first knew any of them; `None`
    /// for a recipient never seen before, which takes its first identifier.
    pub fn finish(self, known: &mut dyn FnMut(&[StableId]) -> Option<StableId>) -> Snapshot {
        let mut recipients = HashMap::new();
        for (id, slot) in self.recipients {
            let s = match slot {
                // a recipient with no identifier this version knows resolves nothing
                Slot::One(c) if c.is_empty() => continue,
                Slot::One(c) => Slot::One(known(&c).unwrap_or_else(|| c[0].clone())),
                Slot::Ambiguous => Slot::Ambiguous,
            };
            recipients.insert(id, s);
        }
        let chats = self
            .chats
            .into_iter()
            .filter_map(|(id, slot)| {
                let s = match slot {
                    Slot::One(r) => match recipients.get(&r)? {
                        Slot::One(s) => Slot::One(s.clone()),
                        Slot::Ambiguous => Slot::Ambiguous,
                    },
                    Slot::Ambiguous => Slot::Ambiguous,
                };
                Some((id, s))
            })
            .collect();
        Snapshot {
            recipients,
            chats,
            colors: self.colors,
            repeats: self.repeats,
        }
    }
}

/// The custom chat colors an `AccountData` frame defines, by local id, each
/// with its stable id over the canonical form of the stripped color under
/// the current table.
fn custom_colors(frame: &[u8]) -> Result<Vec<(u64, StableId)>, Error> {
    let table = crate::table::current();
    let stripped = walker::strip_with(table, RawKind::BackupFrame, frame)?.raw;
    let color = table.message("ChatStyle.CustomChatColor");
    let mut out = Vec::new();
    for account in len_fields(&stripped, 1)? {
        for settings in len_fields(account, 9)? {
            for c in len_fields(settings, 19)? {
                let Some(id) = wire::parse(c)
                    .ok()
                    .and_then(|fs| fs.iter().find(|f| f.number == 1).map(|f| f.value))
                    .and_then(|v| match v {
                        Value::Varint(id) => Some(id),
                        _ => None,
                    })
                else {
                    continue;
                };
                let none = |kind, local_id| Err(Error::UnresolvedRef { kind, local_id });
                let canonical = walker::canonical_with(table, &color, c, &none, Some(1))?;
                out.push((id, stable::custom_color(&canonical)));
            }
        }
    }
    Ok(out)
}

fn len_fields(bytes: &[u8], number: u32) -> Result<Vec<&[u8]>, Error> {
    Ok(wire::parse(bytes)
        .map_err(|error| Error::Wire {
            at: "AccountData".to_owned(),
            error,
        })?
        .into_iter()
        .filter(|f| f.number == number)
        .filter_map(|f| match f.value {
            Value::Len(b) => Some(b),
            _ => None,
        })
        .collect())
}
