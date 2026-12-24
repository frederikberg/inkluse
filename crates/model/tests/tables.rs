//! Identity is content alone: the synthetic Signal folder's second night
//! changes only the messages that changed, and a later table version makes
//! new only what it changes.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use inkluse_core::proto::RawKind;
use inkluse_fixtures::T0_MS;
use inkluse_fixtures::signal_folder::{Changes, DAY_MS, Night, Profile, Shape, SignalFolder};
use inkluse_model::signal::{self, frame};
use inkluse_model::table::{self, Table};
use inkluse_model::{Snapshot, SnapshotBuilder, earlier_identities, walker, wire};
use inkluse_signal_backup::{BackupKey, Folder, Limits, Opened, PathSource};
use prost::Message;
use prost_reflect::DescriptorPool;
use prost_reflect::prost_types::{FieldDescriptorProto, FileDescriptorSet, field_descriptor_proto};

const LIMITS: Limits = Limits {
    frame_bytes: 16 << 20,
    decompressed_bytes: 1 << 30,
};
const CHANGES: Changes = Changes {
    new: 5,
    changed: 3,
    volatile: 4,
};

/// The frames after `BackupInfo` of one night, as the reader returns them.
fn frames(parent: &std::path::Path, f: &SignalFolder, night: &Night) -> Vec<Vec<u8>> {
    let folder = Folder::locate(PathSource::new(parent), LIMITS).unwrap();
    let key = BackupKey::from_recovery_key(&f.recovery_key).unwrap();
    let Opened::Ready(mut s) = folder.open(&night.snapshot, &key).unwrap() else {
        panic!("{} is not ready", night.snapshot);
    };
    s.frames().unwrap().map(|b| b.unwrap()).collect()
}

fn snapshot_of(frames: &[Vec<u8>]) -> Snapshot {
    let mut b = SnapshotBuilder::new();
    for f in frames {
        b.add_frame(f).unwrap();
    }
    b.finish(&mut |_| None)
}

/// The message number the fixture gave a chat item, from its sent time.
fn message_number(frame: &[u8]) -> Option<usize> {
    match signal::Frame::decode(frame).unwrap().item {
        Some(frame::Item::ChatItem(i)) => {
            let first = T0_MS as u64 - 30 * DAY_MS;
            Some(((i.date_sent - first) / 60_000) as usize)
        }
        _ => None,
    }
}

#[test]
fn the_rekeyed_second_night_changes_no_identity_but_the_changed_messages() {
    let dir = tempfile::tempdir().unwrap();
    let f = SignalFolder::new(dir.path(), Profile::standard()).unwrap();
    let one = f.write_night(1, &CHANGES, Shape::Complete).unwrap();
    let two = f.write_night(2, &CHANGES, Shape::Complete).unwrap();
    let observe = |night: &Night| {
        let frames = frames(dir.path(), &f, night);
        let snap = snapshot_of(&frames);
        frames
            .iter()
            .map(|b| {
                let o = walker::observe(RawKind::BackupFrame, b, &snap).unwrap();
                (o.identity, message_number(b))
            })
            .collect::<Vec<_>>()
    };
    let known: BTreeSet<[u8; 64]> = observe(&one).into_iter().map(|(i, _)| i).collect();
    let fresh: BTreeSet<usize> = observe(&two)
        .into_iter()
        .filter(|(i, _)| !known.contains(i))
        .map(|(_, n)| n.expect("only messages change"))
        .collect();
    let expected: BTreeSet<usize> = two
        .changed
        .iter()
        .copied()
        .chain(one.messages..two.messages)
        .chain(two.late_download)
        .collect();
    assert_eq!(fresh, expected);
    // the history is the case the rule is for: every file the phone holds is
    // under a new local key, and one was downloaded between the nights
    let keys = |n: &Night| -> BTreeSet<(usize, [u8; 64])> {
        n.attachments
            .iter()
            .filter_map(|a| Some((a.message, a.local_key?)))
            .collect()
    };
    let rekeyed = keys(&one)
        .iter()
        .filter(|(m, k)| keys(&two).iter().any(|(m2, k2)| m == m2 && k != k2))
        .count();
    assert!(rekeyed >= 2, "{rekeyed} re-keyed attachments");
    assert!(two.late_download.is_some(), "a late download");
    assert!(two.volatile.iter().all(|v| !fresh.contains(v)));
}

/// The pinned descriptor with one field added to `ChatItem`: a field Signal
/// adds after the pin, which a later table names.
fn descriptor_with_new_field() -> &'static DescriptorPool {
    static POOL: OnceLock<DescriptorPool> = OnceLock::new();
    POOL.get_or_init(|| {
        let mut files: Vec<_> = inkluse_model::descriptor::pool()
            .file_descriptor_protos()
            .cloned()
            .collect();
        let item = files
            .iter_mut()
            .flat_map(|f| f.message_type.iter_mut())
            .find(|m| m.name() == "ChatItem")
            .unwrap();
        item.field.push(FieldDescriptorProto {
            name: Some("futureNote".into()),
            number: Some(NEW_FIELD),
            label: Some(field_descriptor_proto::Label::Optional as i32),
            r#type: Some(field_descriptor_proto::Type::String as i32),
            json_name: Some("futureNote".into()),
            ..Default::default()
        });
        DescriptorPool::from_file_descriptor_set(FileDescriptorSet { file: files }).unwrap()
    })
}

const NEW_FIELD: i32 = 900;

/// A later table: version 1's rules over `descriptor`, plus `volatile`.
fn later(
    descriptor: fn() -> &'static DescriptorPool,
    volatile: &'static [(&'static str, u32, &'static str)],
) -> &'static Table {
    let v1 = &table::V1;
    let all: Vec<_> = v1.volatile.iter().chain(volatile).copied().collect();
    Box::leak(Box::new(Table {
        version: 2,
        descriptor,
        allow: v1.allow,
        strip: v1.strip,
        refs: v1.refs,
        volatile: Box::leak(all.into_boxed_slice()),
    }))
}

/// `frame` with `ChatItem` field [`NEW_FIELD`] added.
fn with_new_field(frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in wire::parse(frame).unwrap() {
        match (f.number, f.value) {
            (4, wire::Value::Len(item)) => {
                let mut item = item.to_vec();
                wire::put_len(&mut item, NEW_FIELD as u32, b"a note Signal adds later");
                wire::put_len(&mut out, 4, &item);
            }
            _ => out.extend_from_slice(f.whole),
        }
    }
    out
}

/// The frames a later table writes again over an archive imported under
/// version 1: those whose identity under it is unknown and that no earlier
/// table recognises.
fn written_again(frames: &[Vec<u8>], later: &Table) -> BTreeSet<usize> {
    let snap = snapshot_of(frames);
    let archived: BTreeSet<[u8; 64]> = frames
        .iter()
        .map(|b| {
            walker::observe_with(&table::V1, RawKind::BackupFrame, b, &snap)
                .unwrap()
                .identity
        })
        .collect();
    frames
        .iter()
        .enumerate()
        .filter(|(_, b)| {
            let o = walker::observe_with(later, RawKind::BackupFrame, b, &snap).unwrap();
            let earlier =
                earlier_identities(&[&table::V1], RawKind::BackupFrame, b, &snap, &o.raw).unwrap();
            !archived.contains(&o.identity) && !earlier.iter().any(|i| archived.contains(i))
        })
        .map(|(i, _)| i)
        .collect()
}

fn night_one() -> Vec<Vec<u8>> {
    let dir = tempfile::tempdir().unwrap();
    let f = SignalFolder::new(dir.path(), Profile::standard()).unwrap();
    let one = f.write_night(1, &CHANGES, Shape::Complete).unwrap();
    frames(dir.path(), &f, &one)
}

#[test]
fn a_table_naming_a_new_field_writes_again_only_the_frames_carrying_it() {
    let mut frames = night_one();
    let carrying: BTreeSet<usize> = frames
        .iter()
        .enumerate()
        .filter(|(_, b)| message_number(b).is_some_and(|n| n % 17 == 0))
        .map(|(i, _)| i)
        .collect();
    assert!(carrying.len() >= 3);
    for i in &carrying {
        frames[*i] = with_new_field(&frames[*i]);
    }
    // version 1 removes the field as unknown
    let snap = snapshot_of(&frames);
    let i = *carrying.first().unwrap();
    let under_v1 =
        walker::observe_with(&table::V1, RawKind::BackupFrame, &frames[i], &snap).unwrap();
    assert!(under_v1.stripped.contains(&format!("ChatItem.{NEW_FIELD}")));
    let v2 = later(descriptor_with_new_field, &[]);
    assert_eq!(written_again(&frames, v2), carrying);
}

#[test]
fn a_table_changing_a_volatile_rule_writes_nothing_again() {
    let frames = night_one();
    let v2 = later(
        inkluse_model::descriptor::pool,
        &[("ChatItem.IncomingMessageDetails", 4, "sealedSender")],
    );
    // the rule changes the identity of every incoming message
    let snap = snapshot_of(&frames);
    let moved = frames
        .iter()
        .filter(|b| {
            walker::observe_with(&table::V1, RawKind::BackupFrame, b, &snap)
                .unwrap()
                .identity
                != walker::observe_with(v2, RawKind::BackupFrame, b, &snap)
                    .unwrap()
                    .identity
        })
        .count();
    assert!(moved > 50, "{moved} identities moved");
    assert_eq!(written_again(&frames, v2), BTreeSet::new());
}
