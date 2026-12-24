//! The importer's questions answered by both profiles: two nights of the
//! synthetic Signal folder imported into a phone's index and a computer's
//! full copy take the same decisions, frame by frame and file by file.

use std::collections::BTreeMap;
use std::path::Path;

use inkluse_core::proto::{self, RawKind, entry};
use inkluse_fixtures::T0_MS;
use inkluse_fixtures::signal_folder::{
    AttachmentRef, Changes, DAY_MS, Night, Profile, Shape, SignalFolder, signal_text,
};
use inkluse_model::project::{Projection, Ref, project};
use inkluse_model::signal::{self, frame};
use inkluse_model::{SnapshotBuilder, earlier_identities, message_key, observation, table, walker};
use inkluse_replica::{BlobProgress, Position, Recognition, Replica, Sealed, SnapshotSeen, Update};
use inkluse_signal_backup::{BackupKey, Folder, Limits, Opened, PathSource};
use prost::Message;

const LIMITS: Limits = Limits {
    frame_bytes: 16 << 20,
    decompressed_bytes: 1 << 30,
};
const CHANGES: Changes = Changes {
    new: 5,
    changed: 3,
    volatile: 4,
};

/// The chat, author and sent time of a message.
type Sent = (proto::StableId, proto::StableId, i64);

/// What an import decides for one frame or file.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decision {
    Frame {
        message: Option<usize>,
        recognition: Recognition,
        suppressed: bool,
    },
    File {
        message: usize,
        archived: bool,
    },
}

/// The stores under test: an index always, a full copy where the build has
/// SQLCipher.
fn stores(dir: &Path) -> Vec<Replica> {
    #[allow(unused_mut)]
    let mut out = vec![Replica::open_index(&dir.join("index.db")).unwrap()];
    #[cfg(feature = "sqlcipher")]
    out.push(
        Replica::open_full(
            &dir.join("full.db"),
            &[inkluse_core::keys::ReaderKey::from_bytes(1, [1; 64]).unwrap()],
        )
        .unwrap(),
    );
    out
}

fn message_number(frame: &[u8]) -> Option<usize> {
    match signal::Frame::decode(frame).unwrap().item {
        Some(frame::Item::ChatItem(i)) => {
            Some(((i.date_sent - (T0_MS as u64 - 30 * DAY_MS)) / 60_000) as usize)
        }
        _ => None,
    }
}

fn entry_update(seq: u32, e: &proto::Entry) -> Update {
    let bytes = e.encode_to_vec();
    let mut rh = [0u8; 128];
    rh[..4].copy_from_slice(&seq.to_be_bytes());
    rh[4..68].copy_from_slice(&inkluse_core::h2t::<64>(&bytes));
    Update::Entry {
        position: Position {
            device: [0xde; 16],
            generation: 1,
            epoch: 0,
            seq,
        },
        record_hash: rh,
        sealed: Sealed::Ed25519,
        entry: bytes,
    }
}

fn media(a: &AttachmentRef, at_ms: i64) -> proto::Entry {
    proto::Entry {
        kind: Some(entry::Kind::Media(proto::Media {
            blob: Some(proto::BlobRef {
                id: a.plaintext_hash[..16].to_vec().into(),
                secret: vec![0x5e; 64].into(),
                plaintext_hash: vec![0x11; 128].into(),
                ciphertext_hash: vec![0x22; 128].into(),
                size: a.size,
                chunk_count: 1,
            }),
            account_id: vec![0x11; 16].into(),
            mime_type: "image/jpeg".into(),
            observed_at_ms: at_ms,
            signal_plaintext_hash: a.plaintext_hash.to_vec().into(),
            ..Default::default()
        })),
    }
}

/// One night imported into `r` the way a run does: every frame observed and
/// recognised, what is new or changed and not suppressed written, then every
/// file on the phone the archive lacks. Returns what was decided, and the
/// chat, author and sent time of every message.
fn import(
    r: &mut Replica,
    frames: &[Vec<u8>],
    night: &Night,
    seq: &mut u32,
) -> (Vec<Decision>, BTreeMap<usize, Sent>) {
    let mut b = SnapshotBuilder::new();
    for f in frames {
        b.add_frame(f).unwrap();
    }
    let snap = b.finish(&mut |c| r.known_recipient(c).unwrap());
    let at = night.backup_time_ms as i64;
    let mut decided = Vec::new();
    let mut messages = BTreeMap::new();
    let mut writes = Vec::new();
    for f in frames {
        let o = walker::observe(RawKind::BackupFrame, f, &snap).unwrap();
        let earlier =
            earlier_identities(table::earlier(), RawKind::BackupFrame, f, &snap, &o.raw).unwrap();
        let identity = o.identity;
        let obs = observation(RawKind::BackupFrame, o, [0x11; 16], at, &night.snapshot);
        let key = message_key(&obs).unwrap();
        let recognition = r.recognise(&identity, &earlier, key.as_ref()).unwrap();
        let number = message_number(f);
        let mut suppressed = false;
        if let (Some(n), Projection::Message(m)) = (number, project(&obs).unwrap()) {
            let (Ref::Stable(chat), Ref::Stable(author)) = (&m.chat, &m.author) else {
                panic!("message {n} resolves");
            };
            suppressed = r
                .suppresses_message(chat, author, m.sent_ms as i64)
                .unwrap();
            messages.insert(n, (chat.clone(), author.clone(), m.sent_ms as i64));
        }
        if let Recognition::KnownUnderEarlierTable { archived } = recognition {
            r.note_identity(&identity, &archived).unwrap();
        }
        if matches!(recognition, Recognition::New | Recognition::Changed) && !suppressed {
            writes.push(proto::Entry {
                kind: Some(entry::Kind::Observation(obs)),
            });
        }
        decided.push(Decision::Frame {
            message: number,
            recognition,
            suppressed,
        });
    }
    let text: Vec<Update> = writes
        .iter()
        .map(|e| {
            *seq += 1;
            entry_update(*seq, e)
        })
        .collect();
    r.apply(&text, &[]).unwrap();
    for a in night.attachments.iter().filter(|a| a.local_key.is_some()) {
        let archived = r.knows_file(&a.plaintext_hash).unwrap();
        if !archived {
            *seq += 1;
            r.apply(&[entry_update(*seq, &media(a, at))], &[]).unwrap();
        }
        decided.push(Decision::File {
            message: a.message,
            archived,
        });
    }
    let mut tag = [0u8; 32];
    tag[..8].copy_from_slice(&night.backup_time_ms.to_be_bytes());
    r.remember_snapshot(&SnapshotSeen {
        tag,
        name: night.snapshot.clone(),
        backup_time_ms: at,
        text_archived: true,
        complete: true,
    })
    .unwrap();
    (decided, messages)
}

fn frames(parent: &Path, f: &SignalFolder, night: &Night) -> Vec<Vec<u8>> {
    let folder = Folder::locate(PathSource::new(parent), LIMITS).unwrap();
    let key = BackupKey::from_recovery_key(&f.recovery_key).unwrap();
    let Opened::Ready(mut s) = folder.open(&night.snapshot, &key).unwrap() else {
        panic!("{} is not ready", night.snapshot);
    };
    s.frames().unwrap().map(|b| b.unwrap()).collect()
}

fn count(d: &[Decision], want: impl Fn(&Decision) -> bool) -> usize {
    d.iter().filter(|x| want(x)).count()
}

#[test]
fn both_profiles_take_the_same_import_decisions() {
    let folder_dir = tempfile::tempdir().unwrap();
    let f = SignalFolder::new(folder_dir.path(), Profile::standard()).unwrap();
    let one = f.write_night(1, &CHANGES, Shape::Complete).unwrap();
    let two = f.write_night(2, &CHANGES, Shape::Complete).unwrap();
    let first = frames(folder_dir.path(), &f, &one);
    let second = frames(folder_dir.path(), &f, &two);
    // a changed message the owner redacted between the nights
    let redacted = two.changed[0];

    let dir = tempfile::tempdir().unwrap();
    let mut results = Vec::new();
    for mut r in stores(dir.path()) {
        let mut seq = 0;
        let (night1, messages) = import(&mut r, &first, &one, &mut seq);
        let (chat, author, sent) = messages[&redacted].clone();
        let note = proto::RedactionNote {
            messages: vec![proto::MessageIdentity {
                chat: Some(chat),
                author: Some(author),
                sent_time_ms: sent,
            }],
            ..Default::default()
        };
        r.apply(
            &[Update::Redaction {
                statement: proto::Redaction::default(),
                note: Some(note),
            }],
            &[],
        )
        .unwrap();
        let (night2, _) = import(&mut r, &second, &two, &mut seq);
        let progress = BlobProgress {
            blob_id: [7; 16],
            sealed_secret: vec![1, 2, 3],
            plaintext_hash: [8; 128],
            signal_plaintext_hash: [9; 32],
            next_chunk: 4,
        };
        r.save_blob_progress(&progress).unwrap();
        let unfinished = r.blob_progress().unwrap();
        r.clear_blob_progress(&progress.blob_id).unwrap();
        assert_eq!(unfinished, vec![progress]);
        assert!(r.blob_progress().unwrap().is_empty());
        results.push((
            r.profile(),
            night1,
            night2,
            r.known_messages().unwrap(),
            r.snapshots().unwrap(),
        ));
    }

    let (_, night1, night2, known, seen) = &results[0];
    // night 1: everything is new, every file on the phone is stored
    assert!(night1.iter().all(|d| matches!(
        d,
        Decision::Frame {
            recognition: Recognition::New,
            suppressed: false,
            ..
        } | Decision::File {
            archived: false,
            ..
        }
    )));
    // night 2: the new messages, the changed ones (one suppressed), and only
    // the file downloaded late; renumbering, read flags and new local keys
    // are nothing
    let frame = |rec: Recognition, s: bool| move |d: &Decision| matches!(d, Decision::Frame { recognition, suppressed, .. } if *recognition == rec && *suppressed == s);
    assert_eq!(count(night2, frame(Recognition::New, false)), CHANGES.new);
    assert_eq!(
        count(night2, frame(Recognition::Changed, false)),
        CHANGES.changed
    );
    assert_eq!(count(night2, frame(Recognition::Changed, true)), 1);
    let fresh_files: Vec<usize> = night2
        .iter()
        .filter_map(|d| match d {
            Decision::File {
                message,
                archived: false,
            } => Some(*message),
            _ => None,
        })
        .collect();
    assert_eq!(fresh_files, vec![two.late_download.unwrap()]);
    assert_eq!(*known as usize, two.messages);
    assert_eq!(seen.len(), 2);

    for (profile, n1, n2, k, s) in &results[1..] {
        assert_eq!(n1, night1, "{profile:?}, night 1");
        assert_eq!(n2, night2, "{profile:?}, night 2");
        assert_eq!(k, known, "{profile:?}");
        assert_eq!(s, seen, "{profile:?}");
    }
    #[cfg(feature = "sqlcipher")]
    assert_eq!(results.len(), 2);
}

#[test]
fn the_index_holds_no_message_text() {
    let folder_dir = tempfile::tempdir().unwrap();
    let f = SignalFolder::new(folder_dir.path(), Profile::standard()).unwrap();
    let one = f.write_night(1, &CHANGES, Shape::Complete).unwrap();
    let first = frames(folder_dir.path(), &f, &one);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("index.db");
    {
        let mut r = Replica::open_index(&path).unwrap();
        let mut seq = 0;
        let (decided, _) = import(&mut r, &first, &one, &mut seq);
        assert!(decided.len() > 100);
        assert!(
            r.knows_message(&{
                let snap = {
                    let mut b = SnapshotBuilder::new();
                    for x in &first {
                        b.add_frame(x).unwrap();
                    }
                    b.finish(&mut |_| None)
                };
                let i = first
                    .iter()
                    .position(|x| message_number(x) == Some(7))
                    .unwrap();
                let o = walker::observe(RawKind::BackupFrame, &first[i], &snap).unwrap();
                message_key(&observation(RawKind::BackupFrame, o, [0; 16], 0, "s"))
                    .unwrap()
                    .unwrap()
            })
            .unwrap()
        );
        // nothing to read in an index
        assert!(r.search("synthetic", &Default::default(), 10, 0).is_err());
    }
    let mut bytes = std::fs::read(&path).unwrap();
    if let Ok(wal) = std::fs::read(dir.path().join("index.db-wal")) {
        bytes.extend(wal);
    }
    assert!(bytes.starts_with(b"SQLite format 3"), "a plain SQLite file");
    let text = signal_text(7);
    assert!(
        !bytes.windows(text.len()).any(|w| w == text.as_bytes()),
        "the index holds message text"
    );
    // an index is not opened as a full copy, nor the other way round
    #[cfg(feature = "sqlcipher")]
    assert!(
        Replica::open_full(
            &path,
            &[inkluse_core::keys::ReaderKey::from_bytes(1, [1; 64]).unwrap()]
        )
        .is_err()
    );
}
