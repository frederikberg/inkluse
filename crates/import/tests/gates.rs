//! What keeps a wrong reading of Signal's format out of the archive: the
//! breaker and its way past, field tables, check mode and the diagnostic;
//! and the local status each kind of run leaves.

mod support;

use std::sync::OnceLock;

use inkluse_fixtures::signal_folder::{DAY_MS, Shape};
use inkluse_import::{Config, ImportOptions, Mode, Reason, RunResult, SourceStale, Tables};
use inkluse_model::signal::chat_item;
use inkluse_model::table::{self, Table};
use inkluse_model::wire;
use prost_reflect::DescriptorPool;
use prost_reflect::prost_types::{FieldDescriptorProto, FileDescriptorSet, field_descriptor_proto};
use support::*;

const IMPORT: Mode = Mode::Import(ImportOptions {
    metered_ok: true,
    budget: None,
    past_breaker: false,
    skip_disappearing: false,
});

const HOUR: i64 = 3_600_000;

fn config() -> Config {
    Config::parse(&settings(&[])).unwrap()
}

#[test]
fn a_field_that_changes_every_night_trips_the_breaker_and_past_breaker_goes_through() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let before = w.archive().counts().0;

    // Every incoming message's received time moves by a millisecond: what a
    // field Signal rewrites each night looks like.
    let incoming = std::cell::Cell::new(0);
    let mut nudge = on_items(|i| {
        if let Some(chat_item::DirectionalDetails::Incoming(d)) = &mut i.directional_details {
            d.date_received += 1;
            incoming.set(incoming.get() + 1);
        }
    });
    plant(&w, &one, one.backup_time_ms + DAY_MS, &mut nudge);
    let changed = incoming.get() as u64;

    let tripped = w.run(IMPORT);
    assert_eq!(
        (tripped.result, tripped.reason),
        (RunResult::Failed, Some(Reason::Breaker))
    );
    let b = tripped.report.breaker.unwrap();
    assert_eq!((b.known, b.changed), (before as u64, changed));
    let sample = config().breaker_sample;
    let a = w.archive();
    assert_eq!((a.counts().0 - before) as u64, sample, "exactly the sample");
    assert_eq!(
        a.reports
            .last()
            .unwrap()
            .breaker
            .as_ref()
            .unwrap()
            .sample_size,
        sample
    );
    assert!(tripped.diagnostic.is_some(), "a diagnostic to share");
    let status = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(status.notify.needs_you, Some(Reason::Breaker));
    assert_eq!(status.breaker, Some(b));

    // Asking again without the switch writes nothing more.
    let again = w.run(IMPORT);
    assert_eq!(again.reason, Some(Reason::Breaker));
    assert_eq!((w.archive().counts().0 - before) as u64, sample);

    let past = w.run(Mode::Import(ImportOptions {
        past_breaker: true,
        ..ImportOptions {
            metered_ok: true,
            ..Default::default()
        }
    }));
    assert_eq!(past.result, RunResult::Ok, "{past:?}");
    assert_eq!((w.archive().counts().0 - before) as u64, changed);
    assert!(w.archive().reports.last().unwrap().past_breaker);
    let status = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!((status.breaker, status.notify.needs_you), (None, None));
}

/// The pinned descriptor with `ChatItem` field 900 added, as a later table
/// knows a field Signal added after the pin.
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
            number: Some(900),
            label: Some(field_descriptor_proto::Label::Optional as i32),
            r#type: Some(field_descriptor_proto::Type::String as i32),
            json_name: Some("futureNote".into()),
            ..Default::default()
        });
        DescriptorPool::from_file_descriptor_set(FileDescriptorSet { file: files }).unwrap()
    })
}

/// Version 2: version 1's rules over `descriptor`, plus `volatile`.
fn later(
    descriptor: fn() -> &'static DescriptorPool,
    volatile: &'static [(&'static str, u32, &'static str)],
) -> Tables {
    let v1 = &table::V1;
    let all: Vec<_> = v1.volatile.iter().chain(volatile).copied().collect();
    let v2: &'static Table = Box::leak(Box::new(Table {
        version: 2,
        descriptor,
        allow: v1.allow,
        strip: v1.strip,
        refs: v1.refs,
        volatile: Box::leak(all.into_boxed_slice()),
    }));
    Tables {
        current: v2,
        earlier: Box::leak(Box::new([v1])),
    }
}

/// Every fortieth chat item with field 900: few, as a field Signal adds is
/// on few messages at first.
fn with_new_field(frame: Vec<u8>) -> Vec<u8> {
    with_new_field_on_every(40, frame)
}

/// Every `nth` chat item with field 900.
fn with_new_field_on_every(nth: u64, frame: Vec<u8>) -> Vec<u8> {
    use prost::Message;
    let f = inkluse_model::signal::Frame::decode(frame.as_slice()).unwrap();
    let Some(inkluse_model::signal::frame::Item::ChatItem(i)) = f.item else {
        return frame;
    };
    if i.date_sent / 60_000 % nth != 0 {
        return frame;
    }
    let mut out = Vec::new();
    for f in wire::parse(&frame).unwrap() {
        match (f.number, f.value) {
            (4, wire::Value::Len(item)) => {
                let mut item = item.to_vec();
                wire::put_len(&mut item, 900, b"a note Signal adds later");
                wire::put_len(&mut out, 4, &item);
            }
            _ => out.extend_from_slice(f.whole),
        }
    }
    out
}

#[test]
fn a_later_table_naming_a_field_imports_again_only_the_frames_carrying_it() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    let carrying = std::cell::Cell::new(0usize);
    let mut plant_field = |f: Vec<u8>| {
        let out = with_new_field(f.clone());
        carrying.set(carrying.get() + usize::from(out != f));
        out
    };
    plant(&w, &one, one.backup_time_ms + DAY_MS, &mut plant_field);
    assert!(carrying.get() >= 2);

    // This version does not know the field: removed, counted, nothing lost.
    let first = w.run(IMPORT);
    assert_eq!((first.result, first.reason), (RunResult::Ok, None));
    assert_eq!(first.report.unknown_field_kinds, 1);
    let r = w.archive().reports.last().unwrap().clone();
    assert_eq!(r.unknown_removed[0].path, "ChatItem.900");
    assert_eq!(r.unknown_removed[0].count, carrying.get() as u64);
    let before = w.archive().counts().0;

    let mut copy = |f: Vec<u8>| with_new_field(f);
    plant(&w, &one, one.backup_time_ms + 2 * DAY_MS, &mut copy);
    let w = w.tables(later(descriptor_with_new_field, &[]));
    let second = w.run(IMPORT);
    assert_eq!(second.result, RunResult::Ok, "{second:?}");
    assert_eq!(w.archive().counts().0 - before, carrying.get());
}

#[test]
fn a_later_table_changing_a_volatile_rule_imports_nothing_again() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let before = w.archive().observations.len();
    plant(&w, &one, one.backup_time_ms + DAY_MS, &mut |f| f);
    let w = w.tables(later(
        inkluse_model::descriptor::pool,
        &[("ChatItem.IncomingMessageDetails", 4, "sealedSender")],
    ));
    let out = w.run(IMPORT);
    assert_eq!(out.result, RunResult::Ok, "{out:?}");
    // The new snapshot's BackupInfo, nothing else.
    assert_eq!(w.archive().observations.len() - before, 1);
    assert_eq!(out.report.messages_changed + out.report.messages_new, 0);
}

#[test]
fn a_check_uploads_nothing_and_takes_a_first_look() {
    let w = World::new(Vault::Folder);
    let none = w.run(Mode::Check);
    assert_eq!(
        (none.result, none.reason),
        (RunResult::Waiting, Some(Reason::NoBackup))
    );
    w.night(1, &NO_CHANGES, Shape::IosWriting);
    let writing = w.run(Mode::Check);
    assert_eq!(
        (writing.result, writing.reason),
        (RunResult::Waiting, Some(Reason::SignalStillWriting))
    );
    assert!(writing.report.first_look.is_none());

    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    let look = w.run(Mode::Check);
    assert_eq!(look.result, RunResult::Ok, "{look:?}");
    let f = look.report.first_look.unwrap();
    assert_eq!(f.messages, one.messages as u64);
    assert_eq!(f.chats, 3);
    assert_eq!(f.attachments, one.attachments.len() as u64);
    assert_eq!(
        f.attachments_not_on_phone,
        one.attachments
            .iter()
            .filter(|a| a.local_key.is_none())
            .count() as u64
    );
    assert_eq!(
        f.attachment_bytes,
        one.attachments.iter().map(|a| a.size).sum::<u64>()
    );
    assert!(f.signal_backup_bytes > f.attachment_bytes / 2);
    assert!(f.first_message_at_ms < f.last_message_at_ms);
    assert_eq!(look.report.messages_new, one.messages as u64);

    let store = w.vault_store();
    assert!(checkpoints(&store, &w.device.key_set().device_id()).is_empty());
    use inkluse_client::store::Store;
    assert!(store.list_blobs("", 10).unwrap().blobs.is_empty());
    assert!(!w.tmp.path().join("state/writer").exists());
}

/// A history with names and texts the diagnostic must never carry.
const PLANTED_TEXT: &str = "planted message text 7f3a";

#[test]
fn a_diagnostic_names_rules_and_counts_never_content() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    // A message that refers to a recipient the snapshot does not define.
    let mut broken = on_items(|i| {
        if i.date_sent / 60_000 % 40 == 7 {
            i.author_id = 999_999;
            if let Some(chat_item::Item::StandardMessage(m)) = &mut i.item {
                m.text = Some(inkluse_model::signal::Text {
                    body: PLANTED_TEXT.into(),
                    ..Default::default()
                });
            }
        }
    });
    let name = plant(&w, &one, one.backup_time_ms + DAY_MS, &mut broken);
    let out = w.run(Mode::Check);
    let d = out.diagnostic.expect("a diagnostic");
    assert!(d.contains("unresolved"), "{d}");
    let backup_key: String = w
        .signal
        .backup_key
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let forbidden = [
        PLANTED_TEXT,
        "Contact 0",
        "Synthetic",
        &w.signal.recovery_key,
        &backup_key,
        &w.read_key,
        &name,
        &one.snapshot,
        w.tmp.path().to_str().unwrap(),
    ];
    for f in forbidden {
        assert!(!d.contains(f), "the diagnostic carries {f:?}:\n{d}");
    }

    // The wrong recovery key: a diagnostic without paths or names either.
    let mut wrong = w.signal.backup_key;
    wrong[0] ^= 1;
    let (rk, ds, _) = w.keys();
    let out = w
        .importer
        .run(
            &inkluse_import::Keys {
                read_key: &rk,
                device_secret: &ds,
                signal_backup_key: &wrong,
            },
            inkluse_signal_backup::PathSource::new(w.phone()),
            &*w.open_store(),
            &(),
            IMPORT,
        )
        .unwrap();
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Failed, Some(Reason::WrongSignalKey))
    );
    let d = out.diagnostic.expect("a diagnostic");
    for f in forbidden {
        assert!(!d.contains(f), "the diagnostic carries {f:?}:\n{d}");
    }
    let status = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(status.notify.needs_you, Some(Reason::WrongSignalKey));
}

#[test]
fn the_local_status_says_when_each_notification_is_due() {
    let t = config().thresholds();
    let w = World::new(Vault::Folder);
    let before = inkluse_client::now_ms();
    let waiting = w.run(IMPORT);
    assert_eq!(waiting.reason, Some(Reason::NoBackup));
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(
        (s.last_result, s.reason),
        (Some(RunResult::Waiting), Some(Reason::NoBackup))
    );
    assert_eq!(s.source_clock_ms, None);
    let phone = s
        .phone_clock_ms
        .expect("a waiting run moves the phone clock");
    assert!(phone >= before);
    assert_eq!(s.notify.not_running_at_ms, Some(phone + t.alarm_ms));
    let stale = s.notify.source_stale_at_ms.unwrap();
    assert!(stale >= before + t.alarm_ms && stale <= phone + t.alarm_ms);
    assert_eq!(s.notify.needs_you, None);

    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.source_clock_ms, Some(one.backup_time_ms as i64));
    assert_eq!(
        s.notify.source_stale_at_ms,
        Some(one.backup_time_ms as i64 + 72 * HOUR)
    );
    assert_eq!((s.last_result, s.reason), (Some(RunResult::Ok), None));
    assert_eq!(s.waiting.messages + s.waiting.media_bytes, 0);

    // A run that finds nothing new moves the phone clock, not the source
    // clock.
    let earlier = s.phone_clock_ms.unwrap();
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert!(s.phone_clock_ms.unwrap() >= earlier);
    assert_eq!(s.source_clock_ms, Some(one.backup_time_ms as i64));
}

#[test]
fn the_bundled_settings_name_every_value_and_nothing_else() {
    let text = settings(&[]);
    Config::parse(&text).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
    v.as_object_mut().unwrap().remove("seal_reserve_seconds");
    assert!(Config::parse(&v.to_string()).is_err(), "no default in code");
}

#[test]
fn a_later_table_naming_a_common_field_is_not_stopped_by_the_breaker() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    let carrying = std::cell::Cell::new(0usize);
    let mut plant_field = |f: Vec<u8>| {
        let out = with_new_field_on_every(2, f.clone());
        carrying.set(carrying.get() + usize::from(out != f));
        out
    };
    plant(&w, &one, one.backup_time_ms + DAY_MS, &mut plant_field);
    let first = w.run(IMPORT);
    assert_eq!((first.result, first.reason), (RunResult::Ok, None));
    let before = w.archive().counts().0;
    assert!(carrying.get() * 100 > before * config().breaker_percent as usize);

    // The update that knows the field: the frames carrying it are imported
    // again, and that is not Signal changing something unknown.
    let mut copy = |f: Vec<u8>| with_new_field_on_every(2, f);
    plant(&w, &one, one.backup_time_ms + 2 * DAY_MS, &mut copy);
    let w = w.tables(later(descriptor_with_new_field, &[]));
    let second = w.run(IMPORT);
    assert_eq!(
        (second.result, second.reason),
        (RunResult::Ok, None),
        "{:?}",
        second.report.breaker
    );
    assert_eq!(second.report.messages_changed, 0);
    assert_eq!(w.archive().counts().0 - before, carrying.get());
}

#[test]
fn frames_the_reader_refuses_are_not_a_clean_first_look_or_import() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    // Every second message names an author the snapshot does not define:
    // what a wrong reading of Signal's numbering looks like.
    let refused = std::cell::Cell::new(0u64);
    let mut broken = on_items(|i| {
        if i.date_sent / 60_000 % 2 == 0 {
            i.author_id = 999_999;
            refused.set(refused.get() + 1);
        }
    });
    plant(&w, &one, one.backup_time_ms + DAY_MS, &mut broken);
    let refused = refused.get();
    assert!(refused * 3 > one.messages as u64, "{refused} refused");

    let look = w.run(Mode::Check);
    assert!(
        look.report.first_look.is_none(),
        "a first look of {} messages, {refused} more refused",
        look.report.first_look.as_ref().unwrap().messages,
    );
    assert_eq!(
        (look.result, look.reason),
        (RunResult::Failed, Some(Reason::UnreadableBackup))
    );
    assert_eq!(look.report.frames_refused, refused);
    let d = look.diagnostic.expect("a diagnostic");
    assert!(d.contains("unresolved"), "{d}");
    assert!(
        !d.contains("999999"),
        "a local number in the diagnostic:\n{d}"
    );

    // Above the share, an import stops before writing.
    let out = w.run(IMPORT);
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Failed, Some(Reason::UnreadableBackup)),
        "{refused} messages left out"
    );
    assert_eq!(w.archive().observations.len(), 0);
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.notify.needs_you, Some(Reason::UnreadableBackup));
    assert_eq!(s.notify.source_stale, SourceStale::ImportBehind);
    assert_eq!(s.frames_left_out, refused);
}

/// `frame`, if a chat item with a text, with its body's bytes made other
/// than UTF-8: the generated types refuse it, the walker does not.
fn undecodable(frame: Vec<u8>) -> Vec<u8> {
    use inkluse_model::signal::{self, frame};
    use prost::Message;
    const MARK: &str = "undecodable-text-17";
    let mut f = signal::Frame::decode(frame.as_slice()).unwrap();
    let Some(frame::Item::ChatItem(i)) = &mut f.item else {
        return frame;
    };
    let Some(chat_item::Item::StandardMessage(m)) = &mut i.item else {
        return frame;
    };
    m.text = Some(signal::Text {
        body: MARK.into(),
        ..Default::default()
    });
    let mut out = f.encode_to_vec();
    let at = out
        .windows(MARK.len())
        .position(|w| w == MARK.as_bytes())
        .unwrap();
    out[at..at + MARK.len()].fill(0xff);
    out
}

#[test]
fn a_few_refused_frames_are_left_out_and_said() {
    let w = World::with(
        Vault::Folder,
        inkluse_fixtures::signal_folder::Profile::standard(),
        &[("refused_percent", 5.into())],
    );
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    // One message naming an author the snapshot does not define, one whose
    // text is not UTF-8.
    let (unresolved, broken) = (std::cell::Cell::new(false), std::cell::Cell::new(false));
    let mut change = |f: Vec<u8>| {
        let mut out = on_items(|i| {
            if !unresolved.get() && i.date_sent / 60_000 % 40 == 7 {
                unresolved.set(true);
                i.author_id = 999_999;
            }
        })(f);
        if !broken.get() {
            let b = undecodable(out.clone());
            if b != out {
                broken.set(true);
                out = b;
            }
        }
        out
    };
    plant(&w, &one, one.backup_time_ms + DAY_MS, &mut change);
    assert!(unresolved.get() && broken.get());

    let out = w.run(IMPORT);
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Ok, Some(Reason::FramesLeftOut)),
        "{out:?}"
    );
    assert_eq!(out.report.frames_refused, 2);
    let d = out.diagnostic.expect("a diagnostic");
    assert!(
        d.contains("unresolved") && d.contains("does not decode"),
        "{d}"
    );
    assert!(!d.contains("999999"), "{d}");
    assert_eq!(w.archive().counts().0, one.messages - 2);
    let r = w.archive().reports.last().unwrap().clone();
    assert_eq!(
        r.skipped
            .iter()
            .filter(|s| s.what == "frame")
            .map(|s| s.count)
            .sum::<u64>(),
        2
    );
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.frames_left_out, 2);
    assert_eq!(s.notify.needs_you, Some(Reason::FramesLeftOut));
}

#[test]
fn an_unreadable_backup_and_a_refusing_vault_notify_at_once_and_blame_no_one_else() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.notify.source_stale, SourceStale::NoNewBackup);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok, "nothing new");
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(
        (s.notify.source_stale, s.notify.needs_you),
        (SourceStale::NoNewBackup, None)
    );

    // Signal writes a format version this reader does not know.
    let name = inkluse_fixtures::signal_folder::snapshot_name(one.backup_time_ms + DAY_MS);
    plant_as(
        &w,
        &one,
        &name,
        one.backup_time_ms + DAY_MS,
        &mut |i| i.version = 2,
        &mut |f| f,
    );
    let out = w.run(IMPORT);
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Failed, Some(Reason::UnreadableBackup))
    );
    assert!(out.diagnostic.unwrap().contains("version"));
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.notify.needs_you, Some(Reason::UnreadableBackup));
    assert_eq!(s.notify.source_stale, SourceStale::ImportBehind);
    assert_eq!(s.source_clock_ms, Some(one.backup_time_ms as i64));

    // A vault that refuses what the run writes.
    plant(&w, &one, one.backup_time_ms + 2 * DAY_MS, &mut |f| f);
    let vault = w.tmp.path().join("vault");
    let refusing = move |_: inkluse_import::StoreRequest<'_>| -> inkluse_client::Result<
        Box<dyn inkluse_client::store::Store>,
    > {
        Ok(Box::new(Flaky {
            inner: inkluse_client::store::folder::FolderStore::open(
                &vault,
                inkluse_client::store::folder::FolderMode::Vault,
            )?,
            fail_at: 1,
            how: Cut::Refused,
            calls: Default::default(),
        }))
    };
    let out = w.run_through(&refusing, &(), IMPORT);
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Failed, Some(Reason::VaultRefused))
    );
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.notify.needs_you, Some(Reason::VaultRefused));
    assert_eq!(s.notify.source_stale, SourceStale::ImportBehind);
}

#[test]
fn past_breaker_goes_past_only_the_snapshot_it_was_shown_for() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let nudged = |by: u64| {
        on_items(move |i| {
            if let Some(chat_item::DirectionalDetails::Incoming(d)) = &mut i.directional_details {
                d.date_received += by;
            }
        })
    };
    plant(&w, &one, one.backup_time_ms + DAY_MS, &mut nudged(1));
    assert_eq!(w.run(IMPORT).reason, Some(Reason::Breaker));

    // Another night changes the same fields again before he presses
    // "Import anyway" for the first.
    plant(&w, &one, one.backup_time_ms + 2 * DAY_MS, &mut nudged(2));
    let past = w.run(Mode::Import(ImportOptions {
        past_breaker: true,
        ..match IMPORT {
            Mode::Import(o) => o,
            Mode::Check => unreachable!(),
        }
    }));
    assert_eq!(
        (past.result, past.reason),
        (RunResult::Failed, Some(Reason::Breaker)),
        "went past a breaker nobody was shown"
    );
}

/// Copies snapshot `from` of the phone's folder to the name `to`.
fn copy_snapshot(w: &World, from: &str, to: &str) {
    let root = w.phone().join("SignalBackups");
    std::fs::create_dir(root.join(to)).unwrap();
    for e in std::fs::read_dir(root.join(from)).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), root.join(to).join(e.file_name())).unwrap();
    }
}

#[test]
fn the_newest_snapshot_is_the_newest_by_its_authenticated_time_not_its_name() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let two = w.night(2, &CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);

    // Night 1's snapshot again, under a name later than night 2's.
    let later_name = inkluse_fixtures::signal_folder::snapshot_name(two.backup_time_ms + DAY_MS);
    copy_snapshot(&w, &one.snapshot, &later_name);
    let out = w.run(IMPORT);
    assert_eq!(out.result, RunResult::Ok, "{out:?}");
    assert_eq!(
        out.report.snapshot_written_at_ms,
        Some(two.backup_time_ms as i64)
    );
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.source_clock_ms, Some(two.backup_time_ms as i64));
}

#[test]
fn a_snapshot_from_a_wrong_phone_clock_is_not_the_newest() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let future = inkluse_client::now_ms() as u64 + 2 * DAY_MS;
    plant(&w, &one, future, &mut |f| f);
    let out = w.run(IMPORT);
    assert_eq!(out.result, RunResult::Ok, "{out:?}");
    assert_eq!(
        out.report.snapshot_written_at_ms,
        Some(one.backup_time_ms as i64)
    );
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.source_clock_ms, Some(one.backup_time_ms as i64));
}

#[test]
fn a_known_snapshot_keeps_the_time_it_was_authenticated_with() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    // What the index remembers of the snapshot, not what `main` says
    // before a pass verified it, is the source clock of a run that only
    // recognises it.
    let remembered = one.backup_time_ms as i64 + HOUR;
    let mut index = inkluse_replica::Replica::open_index(&w.importer.index_path()).unwrap();
    let mut seen = index
        .snapshots()
        .unwrap()
        .into_iter()
        .find(|s| s.name == one.snapshot)
        .unwrap();
    seen.backup_time_ms = remembered;
    index.remember_snapshot(&seen).unwrap();
    drop(index);
    let out = w.run(IMPORT);
    assert_eq!(out.result, RunResult::Ok);
    assert_eq!(out.report.snapshot_written_at_ms, Some(remembered));
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.source_clock_ms, Some(remembered));
}

#[test]
fn a_wrong_key_is_not_taken_for_signal_still_writing() {
    let w = World::new(Vault::Folder);
    w.night(1, &NO_CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    w.night(2, &CHANGES, Shape::IosWriting);
    let mut wrong = w.signal.backup_key;
    wrong[0] ^= 1;
    let (rk, ds, _) = w.keys();
    let out = w
        .importer
        .run(
            &inkluse_import::Keys {
                read_key: &rk,
                device_secret: &ds,
                signal_backup_key: &wrong,
            },
            inkluse_signal_backup::PathSource::new(w.phone()),
            &*w.open_store(),
            &(),
            IMPORT,
        )
        .unwrap();
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Failed, Some(Reason::WrongSignalKey))
    );
}

#[test]
fn a_read_key_of_another_archive_is_refused() {
    let w = World::new(Vault::Folder);
    w.night(1, &NO_CHANGES, Shape::Complete);
    let other = World::of_archive(
        [4; 64],
        Vault::Folder,
        inkluse_fixtures::signal_folder::Profile::standard(),
        &[],
    );
    let (_, ds, sk) = w.keys();
    let out = w.importer.run(
        &inkluse_import::Keys {
            read_key: &other.read_key,
            device_secret: &ds,
            signal_backup_key: &sk,
        },
        inkluse_signal_backup::PathSource::new(w.phone()),
        &*w.open_store(),
        &(),
        IMPORT,
    );
    assert!(
        matches!(out, Err(inkluse_import::Error::InvalidKey(_))),
        "{out:?}"
    );
    assert!(w.archive().observations.is_empty());
}
