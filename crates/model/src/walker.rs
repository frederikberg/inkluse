//! The canonical walker (spec/field-table.md): strip, references, canonical
//! form and identity, all on protobuf wire format, navigated by the pinned
//! `backup.proto` descriptor. Signal's bytes are never decoded into generated
//! types and re-encoded: the fields that stay keep their bytes exactly, and
//! fields the descriptor does not define are removed.

use std::collections::BTreeSet;

use inkluse_core::proto::{LocalRef, LocalRefKind, RawKind, StableId};
use inkluse_core::{Label, h2t};
use prost::Message;
use prost_reflect::{FieldDescriptor, Kind, MessageDescriptor};

use crate::snapshot::Snapshot;
use crate::table::{self, Table};
use crate::wire::{self, Field, Value};
use crate::{Error, descriptor};

/// A frame after the strip rules: what an `Observation` stores. Its `Debug`
/// leaves out `raw`, which is message plaintext.
#[derive(Clone, PartialEq, Eq)]
pub struct Stripped {
    pub raw: Vec<u8>,
    /// Paths of removed fields, each once, sorted: `Contact.profileKey`, or
    /// the number for a field the descriptor does not name (`AccountData.99`).
    pub stripped: Vec<String>,
}

/// A frame made ready to seal: `raw`, `stripped`, `refs`, `identity` and
/// `message_ordinal` of an `Observation`. Its `Debug` leaves out `raw`,
/// which is message plaintext.
#[derive(Clone, PartialEq)]
pub struct Observed {
    pub raw: Vec<u8>,
    pub stripped: Vec<String>,
    pub refs: Vec<LocalRef>,
    pub identity: [u8; 64],
    /// [`Snapshot::message_ordinal`] of the frame.
    pub message_ordinal: u32,
}

impl std::fmt::Debug for Stripped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stripped")
            .field("raw_len", &self.raw.len())
            .field("stripped", &self.stripped)
            .finish()
    }
}

impl std::fmt::Debug for Observed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Observed")
            .field("raw_len", &self.raw.len())
            .field("stripped", &self.stripped)
            .field("refs", &self.refs.len())
            .field("message_ordinal", &self.message_ordinal)
            .finish_non_exhaustive()
    }
}

/// The top-level message of a raw kind in `table`'s descriptor.
pub fn root(table: &Table, kind: RawKind) -> Result<MessageDescriptor, Error> {
    let name = match kind {
        RawKind::BackupInfo => "BackupInfo",
        RawKind::BackupFrame => "Frame",
        _ => return Err(Error::UnsupportedRawKind),
    };
    Ok(table.message(name))
}

/// Strip, references, canonical form and identity of one message of Signal's
/// backup under the current table: the leading `BackupInfo` or one `Frame`,
/// without its length prefix.
pub fn observe(kind: RawKind, bytes: &[u8], snapshot: &Snapshot) -> Result<Observed, Error> {
    observe_with(table::current(), kind, bytes, snapshot)
}

/// [`observe`] under `table`.
pub fn observe_with(
    table: &Table,
    kind: RawKind,
    bytes: &[u8],
    snapshot: &Snapshot,
) -> Result<Observed, Error> {
    let s = strip_with(table, kind, bytes)?;
    let md = root(table, kind)?;
    let refs = resolve_refs(table, &md, &s.raw, snapshot)?;
    let canonical = canonical(table, &md, &s.raw, snapshot)?;
    Ok(Observed {
        identity: identity(&canonical),
        raw: s.raw,
        stripped: s.stripped,
        refs,
        message_ordinal: match kind {
            RawKind::BackupFrame => snapshot.message_ordinal(bytes),
            _ => 0,
        },
    })
}

/// The identities a frame has under each of `earlier` (newest first) whose
/// strip leaves the same bytes as `raw`, the frame's `raw` under the current
/// table. A frame whose identity under the current table is unknown is known
/// when one of these is: the newer table changed a rule, not what the frame
/// carries. Under a table whose strip leaves other bytes, the frame carries
/// something the earlier table removed and is observed again.
pub fn earlier_identities(
    earlier: &[&Table],
    kind: RawKind,
    bytes: &[u8],
    snapshot: &Snapshot,
    raw: &[u8],
) -> Result<Vec<[u8; 64]>, Error> {
    let mut out = Vec::new();
    for t in earlier {
        let s = strip_with(t, kind, bytes)?;
        if s.raw == raw {
            out.push(identity(&canonical(t, &root(t, kind)?, &s.raw, snapshot)?));
        }
    }
    Ok(out)
}

/// The identities a frame has under each of `earlier` (newest first) whose
/// strip leaves other bytes than `raw`, the frame's `raw` under the current
/// table: a field the current table names and an earlier one removed. Such a
/// frame known by one of these is observed again with the field, and is not
/// a change Signal made.
pub fn earlier_identities_of_other_bytes(
    earlier: &[&Table],
    kind: RawKind,
    bytes: &[u8],
    snapshot: &Snapshot,
    raw: &[u8],
) -> Result<Vec<[u8; 64]>, Error> {
    let mut out = Vec::new();
    for t in earlier {
        let s = strip_with(t, kind, bytes)?;
        if s.raw != raw {
            out.push(identity(&canonical(t, &root(t, kind)?, &s.raw, snapshot)?));
        }
    }
    Ok(out)
}

/// `H2t(Label("identity", canonical), 64)`: the content alone. The table
/// version is recorded beside it (`Observation.canonical_table`).
pub fn identity(canonical: &[u8]) -> [u8; 64] {
    h2t::<64>(Label::new("identity").field(canonical).as_bytes())
}

/// Applies the current table's strip rules to one message.
pub fn strip(kind: RawKind, bytes: &[u8]) -> Result<Stripped, Error> {
    strip_with(table::current(), kind, bytes)
}

/// Applies `table`'s strip rules to one message.
pub fn strip_with(table: &Table, kind: RawKind, bytes: &[u8]) -> Result<Stripped, Error> {
    let md = root(table, kind)?;
    let mut paths = BTreeSet::new();
    let raw = strip_message(table, &md, bytes, &mut paths)?.unwrap_or_else(|| bytes.to_vec());
    Ok(Stripped {
        raw,
        stripped: paths.into_iter().collect(),
    })
}

/// The wire type a field's declared type is encoded with; a repeated scalar
/// may also arrive packed.
fn wire_matches(fd: &FieldDescriptor, w: u8) -> bool {
    let declared = match fd.kind() {
        Kind::Double | Kind::Fixed64 | Kind::Sfixed64 => wire::FIXED64,
        Kind::Float | Kind::Fixed32 | Kind::Sfixed32 => wire::FIXED32,
        Kind::String | Kind::Bytes | Kind::Message(_) => wire::LEN,
        _ => wire::VARINT,
    };
    w == declared || (w == wire::LEN && fd.is_list() && is_scalar(fd))
}

/// Numeric and enum fields: the ones a repeated field may pack.
fn is_scalar(fd: &FieldDescriptor) -> bool {
    !matches!(fd.kind(), Kind::String | Kind::Bytes | Kind::Message(_))
}

/// The descriptor of a field as it arrived: `None` when the number is
/// unknown or the wire type differs from the declared one.
fn known_field(md: &MessageDescriptor, f: &Field<'_>) -> Option<FieldDescriptor> {
    md.get_field(f.number).filter(|fd| wire_matches(fd, f.wire))
}

/// The message a field descends into, if it is one and arrived as one.
fn sub_message(fd: &FieldDescriptor, f: &Field<'_>) -> Option<MessageDescriptor> {
    match (fd.kind(), f.wire) {
        (Kind::Message(m), wire::LEN) => Some(m),
        _ => None,
    }
}

fn path(md: &MessageDescriptor, number: u32) -> String {
    let name = descriptor::short_name(md);
    match md.get_field(number) {
        Some(fd) => format!("{name}.{}", fd.name()),
        None => format!("{name}.{number}"),
    }
}

fn wire_err(md: &MessageDescriptor) -> impl Fn(wire::WireError) -> Error + '_ {
    move |error| Error::Wire {
        at: descriptor::short_name(md).to_owned(),
        error,
    }
}

/// Returns the stripped content, or `None` when nothing in it changed.
/// Fields the pinned descriptor does not define, or that arrive with another
/// wire type than it declares, are removed at any depth: a field Signal adds
/// later never enters the archive under this table.
fn strip_message(
    table: &Table,
    md: &MessageDescriptor,
    bytes: &[u8],
    paths: &mut BTreeSet<String>,
) -> Result<Option<Vec<u8>>, Error> {
    let fields = wire::parse(bytes).map_err(wire_err(md))?;
    let name = descriptor::short_name(md);
    let allow = table.allow_list(name);
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    for f in &fields {
        let known = known_field(md, f);
        let remove = known.is_none()
            || table.is_stripped(name, f.number)
            || allow.is_some_and(|keep| !keep.iter().any(|(n, _)| *n == f.number));
        if remove {
            paths.insert(path(md, f.number));
            changed = true;
            continue;
        }
        let sub = known.as_ref().and_then(|fd| sub_message(fd, f));
        match (sub, f.value) {
            (Some(sub), Value::Len(content)) => match strip_message(table, &sub, content, paths)? {
                Some(new) => {
                    changed = true;
                    out.extend_from_slice(f.tag);
                    wire::put_varint(&mut out, new.len() as u64);
                    out.extend_from_slice(&new);
                }
                None => out.extend_from_slice(f.whole),
            },
            _ => out.extend_from_slice(f.whole),
        }
    }
    Ok(changed.then_some(out))
}

/// The message without fields whose number the descriptor knows but which
/// arrived with another wire type: what the generated types can decode, with
/// such fields treated as unknown, as the field table says.
pub fn decodable(kind: RawKind, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    fn walk(md: &MessageDescriptor, bytes: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let mut out = Vec::with_capacity(bytes.len());
        let mut changed = false;
        for f in wire::parse(bytes).map_err(wire_err(md))? {
            let known = known_field(md, &f);
            if known.is_none() && md.get_field(f.number).is_some() {
                changed = true;
                continue;
            }
            match (known.as_ref().and_then(|fd| sub_message(fd, &f)), f.value) {
                (Some(sub), Value::Len(content)) => match walk(&sub, content)? {
                    Some(new) => {
                        changed = true;
                        out.extend_from_slice(f.tag);
                        wire::put_varint(&mut out, new.len() as u64);
                        out.extend_from_slice(&new);
                    }
                    None => out.extend_from_slice(f.whole),
                },
                _ => out.extend_from_slice(f.whole),
            }
        }
        Ok(changed.then_some(out))
    }
    Ok(walk(&root(table::current(), kind)?, bytes)?.unwrap_or_else(|| bytes.to_vec()))
}

/// Every backup-local number in a stripped message, in walk order.
pub fn local_refs(kind: RawKind, raw: &[u8]) -> Result<Vec<(LocalRefKind, u64)>, Error> {
    let t = table::current();
    let mut out = Vec::new();
    collect_refs(t, &root(t, kind)?, raw, &mut out)?;
    Ok(out)
}

fn collect_refs(
    table: &Table,
    md: &MessageDescriptor,
    bytes: &[u8],
    out: &mut Vec<(LocalRefKind, u64)>,
) -> Result<(), Error> {
    let name = descriptor::short_name(md);
    for f in wire::parse(bytes).map_err(wire_err(md))? {
        let Some(fd) = known_field(md, &f) else {
            continue;
        };
        if let Some(kind) = table.ref_kind(name, f.number) {
            for id in ref_values(md, &f)? {
                out.push((kind, id));
            }
        } else if let (Some(sub), Value::Len(content)) = (sub_message(&fd, &f), f.value) {
            collect_refs(table, &sub, content, out)?;
        }
    }
    Ok(())
}

/// The local numbers of a reference field: one varint, or a packed list.
fn ref_values(md: &MessageDescriptor, f: &Field<'_>) -> Result<Vec<u64>, Error> {
    match f.value {
        Value::Varint(v) => Ok(vec![v]),
        Value::Len(b) => wire::parse_packed_varints(b).map_err(wire_err(md)),
        _ => Ok(vec![]),
    }
}

/// `Observation.refs`: each distinct `(kind, local id)` once, sorted, with
/// what it resolves to. A number the snapshot cannot resolve fails the frame.
pub fn resolve_refs(
    table: &Table,
    md: &MessageDescriptor,
    raw: &[u8],
    snapshot: &Snapshot,
) -> Result<Vec<LocalRef>, Error> {
    let mut found = Vec::new();
    collect_refs(table, md, raw, &mut found)?;
    let distinct: BTreeSet<(i32, u64)> = found.into_iter().map(|(k, id)| (k as i32, id)).collect();
    distinct
        .into_iter()
        .map(|(k, local_id)| {
            let kind = LocalRefKind::try_from(k).unwrap_or(LocalRefKind::Unspecified);
            let stable = snapshot.resolve(kind, local_id)?;
            Ok(LocalRef {
                kind: k,
                local_id,
                stable: Some(stable.clone()),
            })
        })
        .collect()
}

/// The canonical form of a stripped message: volatile fields removed,
/// references replaced by their `StableId` bytes, fields sorted by number,
/// message fields canonicalised recursively, minimal varints throughout.
pub fn canonical(
    table: &Table,
    md: &MessageDescriptor,
    raw: &[u8],
    snapshot: &Snapshot,
) -> Result<Vec<u8>, Error> {
    canonical_with(
        table,
        md,
        raw,
        &|kind, id| snapshot.resolve(kind, id).cloned(),
        None,
    )
}

pub(crate) type Resolve<'a> = dyn Fn(LocalRefKind, u64) -> Result<StableId, Error> + 'a;

/// `drop`: a field number of `md` itself left out (the custom color's `id`).
pub(crate) fn canonical_with(
    table: &Table,
    md: &MessageDescriptor,
    raw: &[u8],
    resolve: &Resolve<'_>,
    drop: Option<u32>,
) -> Result<Vec<u8>, Error> {
    let name = descriptor::short_name(md);
    let mut parts: Vec<(u32, Vec<u8>)> = Vec::new();
    for f in wire::parse(raw).map_err(wire_err(md))? {
        if drop == Some(f.number) || table.is_volatile(name, f.number) {
            continue;
        }
        let mut enc = Vec::new();
        let known = known_field(md, &f);
        if let (Some(kind), Some(_)) = (table.ref_kind(name, f.number), &known) {
            for id in ref_values(md, &f)? {
                wire::put_len(&mut enc, f.number, &resolve(kind, id)?.encode_to_vec());
            }
        } else if let (Some(sub), Value::Len(content)) =
            (known.as_ref().and_then(|fd| sub_message(fd, &f)), f.value)
        {
            wire::put_len(
                &mut enc,
                f.number,
                &canonical_with(table, &sub, content, resolve, None)?,
            );
        } else if let Some((fd, packed)) = match (&known, f.value) {
            (Some(fd), Value::Len(b)) if is_scalar(fd) => Some((fd, b)),
            _ => None,
        } {
            // a packed repeated scalar: one field per element, as if unpacked
            for v in unpack(md, fd, packed)? {
                wire::put_field(&mut enc, f.number, &v);
            }
        } else {
            wire::put_field(&mut enc, f.number, &f.value);
        }
        parts.push((f.number, enc));
    }
    parts.sort_by_key(|(n, _)| *n);
    Ok(parts.into_iter().flat_map(|(_, b)| b).collect())
}

/// The elements of a packed repeated scalar, by the element's wire type.
fn unpack<'a>(
    md: &MessageDescriptor,
    fd: &FieldDescriptor,
    mut b: &'a [u8],
) -> Result<Vec<Value<'a>>, Error> {
    let width = match fd.kind() {
        Kind::Double | Kind::Fixed64 | Kind::Sfixed64 => 8,
        Kind::Float | Kind::Fixed32 | Kind::Sfixed32 => 4,
        _ => 0,
    };
    let truncated = || Error::Wire {
        at: descriptor::short_name(md).to_owned(),
        error: wire::WireError::Truncated,
    };
    let mut out = Vec::new();
    while !b.is_empty() {
        if width == 0 {
            let (v, n) = wire::read_varint(b).map_err(wire_err(md))?;
            out.push(Value::Varint(v));
            b = &b[n..];
        } else {
            let (e, rest) = b.split_at_checked(width).ok_or_else(truncated)?;
            out.push(if width == 8 {
                Value::Fixed64(e)
            } else {
                Value::Fixed32(e)
            });
            b = rest;
        }
    }
    Ok(out)
}
