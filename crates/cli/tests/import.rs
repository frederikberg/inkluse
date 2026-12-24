//! `inkluse` as an importer: a computer enrolled by `init --importer`
//! imports a synthetic Signal backup folder, gets the same archive as the
//! import library's own run over that folder, and names the field behind a
//! tripped breaker without showing content.

mod support;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use inkluse_client::owner::{self, Owner};
use inkluse_client::read_key::ReadKey;
use inkluse_client::reader::{
    Consumer, ConsumerError, EntryContent, Reader, ReaderConfig, VerifiedEntry, VerifiedRedaction,
};
use inkluse_client::status::Memory;
use inkluse_client::store::Store;
use inkluse_client::store::folder::{FolderMode, FolderStore};
use inkluse_core::keys::{ArchiveKey, DeviceId};
use inkluse_core::proto;
use inkluse_core::record::Position;
use inkluse_core::sig::Signer;
use inkluse_fixtures::signal_folder::{Changes, DAY_MS, Night, Profile, Shape, SignalFolder};
use inkluse_import::{ImportOptions, Importer, Keys, Mode, RunResult, StoreRequest};
use inkluse_model::signal::{self, chat_item, frame};
use inkluse_signal_backup::{BackupKey, Folder, Limits, Opened, PathSource};
use prost::Message;
use serde_json::Value;
use sha2::{Digest, Sha256};
use support::{Env, q};

const NONE: Changes = Changes {
    new: 0,
    changed: 0,
    volatile: 0,
};

/// A computer with Signal's folder on it, enrolled as the importer of an
/// archive in a folder vault that `inkluse init --importer` made.
struct Importing {
    base: tempfile::TempDir,
    signal: SignalFolder,
    env: Env,
}

impl Importing {
    fn new() -> Importing {
        let base = tempfile::tempdir().unwrap();
        let signal = SignalFolder::new(&base.path().join("phone"), Profile::standard()).unwrap();
        let env = Env::new(&format!(
            "vault = {}\nread_key_from = \"file:{}\"\nsignal_key_from = \"file:{}\"\n",
            q(&base.path().join("vault")),
            base.path().join("read-key").display(),
            base.path().join("signal-key").display(),
        ));

        // Signal's recovery key is never an argument, and never echoed.
        let recovery = base.path().join("recovery-key");
        std::fs::write(&recovery, &signal.recovery_key).unwrap();
        let wrong = base.path().join("from-argument");
        let (code, _, err) = env.run(&[
            "signal-key",
            "derive",
            "--from",
            &signal.recovery_key,
            "--to",
            &format!("file:{}", wrong.display()),
        ]);
        assert_eq!(code, 2, "{err}");
        assert!(!err.contains(&signal.recovery_key[8..40]), "{err}");
        assert!(!wrong.exists());
        let (code, doc) = env.json(&[
            "signal-key",
            "derive",
            "--from",
            &format!("file:{}", recovery.display()),
            "--to",
            &format!("file:{}", base.path().join("signal-key").display()),
        ]);
        assert_eq!((code, &doc["written"]), (0, &Value::Bool(true)), "{doc}");

        let key = base.path().join("archive-key");
        let (code, init) = env.json(&[
            "init",
            "--importer",
            "--archive-key-to",
            &format!("file:{}", key.display()),
        ]);
        assert_eq!(code, 0, "{init}");
        assert!(init["importer"].is_string(), "{init}");
        let (code, issued) = env.owner(
            &key,
            &[
                "read-key",
                "--to",
                &format!("file:{}", base.path().join("read-key").display()),
            ],
        );
        assert_eq!(code, 0, "{issued}");
        Importing { base, signal, env }
    }

    fn phone(&self) -> PathBuf {
        self.base.path().join("phone")
    }

    fn vault(&self) -> PathBuf {
        self.base.path().join("vault")
    }

    fn read_key(&self) -> String {
        std::fs::read_to_string(self.base.path().join("read-key")).unwrap()
    }

    fn import(&self, flags: &[&str]) -> (i32, Value) {
        let phone = self.phone();
        let mut args = vec!["import"];
        args.extend_from_slice(flags);
        args.push(phone.to_str().unwrap());
        self.env.json(&args)
    }
}

/// What an archive holds: observation identities and Signal's plaintext
/// hashes of its media.
#[derive(Default)]
struct Content {
    identities: BTreeSet<Vec<u8>>,
    media: BTreeSet<Vec<u8>>,
}

impl Consumer for Content {
    fn entry(&mut self, e: &VerifiedEntry<'_>) -> Result<(), ConsumerError> {
        let EntryContent::Opened(bytes) = e.content else {
            return Err("an entry did not open".into());
        };
        match proto::Entry::decode(bytes)?.kind {
            Some(proto::entry::Kind::Observation(o)) => {
                self.identities.insert(o.identity.to_vec());
            }
            Some(proto::entry::Kind::Media(m)) => {
                self.media.insert(m.signal_plaintext_hash.to_vec());
            }
            _ => {}
        }
        Ok(())
    }
    fn sealed(&mut self, _: &DeviceId, _: Position) -> Result<(), ConsumerError> {
        Ok(())
    }
    fn redaction(&mut self, _: &VerifiedRedaction) -> Result<(), ConsumerError> {
        Ok(())
    }
    fn retract(&mut self, _: &DeviceId, _: Option<Position>) -> Result<(), ConsumerError> {
        Ok(())
    }
    fn commit(&mut self, _: &[u8]) -> Result<(), ConsumerError> {
        Ok(())
    }
}

fn content(vault: &Path, read_key: &str) -> Content {
    let rk = ReadKey::from_text(read_key).unwrap();
    let store = FolderStore::open(vault, FolderMode::Vault).unwrap();
    let mut reader = Reader::new(
        ReaderConfig {
            owner_anchor: rk.owner_anchor,
            keys: rk.keys.clone(),
            floor: None,
            page_size: 200,
        },
        None,
    )
    .unwrap();
    let mut c = Content::default();
    let report = reader
        .sync(
            &store,
            &mut c,
            &inkluse_client::clocks::Thresholds {
                warning_ms: 1,
                alarm_ms: 2,
                seal_warning_ms: 1,
                seal_alarm_ms: 2,
                skew_ms: 300_000,
            },
            inkluse_client::now_ms(),
        )
        .unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    c
}

/// The import library's own run over `phone`, into an archive of its own.
fn reference(dir: &Path, phone: &Path, signal: &SignalFolder) -> Content {
    let o = Owner::new(ArchiveKey::from_bytes([3; 64]));
    let vault = dir.join("vault");
    let store = FolderStore::create(&vault, &o.owner_anchor, FolderMode::Vault).unwrap();
    let device = Signer::generate();
    let enrolled = owner::enrol(
        &store,
        &o,
        &device.key_set(),
        &[],
        &mut Memory::new(&o.owner_anchor),
        inkluse_client::now_ms(),
    )
    .unwrap();
    let settings = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/import.json5"),
    )
    .unwrap();
    let importer = Importer::new(&dir.join("state"), &settings, "reference").unwrap();
    let open = |_: StoreRequest<'_>| -> inkluse_client::Result<Box<dyn Store>> {
        Ok(Box::new(FolderStore::open(&vault, FolderMode::Vault)?))
    };
    let out = importer
        .run(
            &Keys {
                read_key: &enrolled.read_key,
                device_secret: &device.to_secret_bytes(),
                signal_backup_key: &signal.backup_key,
            },
            PathSource::new(phone),
            &open,
            &(),
            Mode::Import(ImportOptions {
                metered_ok: true,
                ..ImportOptions::default()
            }),
        )
        .unwrap();
    assert_eq!(out.result, RunResult::Ok, "{out:?}");
    content(&vault, &enrolled.read_key)
}

#[test]
fn a_folder_imported_on_this_computer_equals_the_librarys_own_run_and_its_files_come_back() {
    let w = Importing::new();
    let night = w.signal.write_night(1, &NONE, Shape::Complete).unwrap();

    let (code, look) = w.import(&["--check"]);
    assert_eq!(code, 0, "{look}");
    assert_eq!(look["check"], true);
    assert!(look["report"]["first_look"]["messages"].as_u64().unwrap() > 0);
    assert_eq!(
        look["report"]["observations_written"], 0,
        "a check uploads nothing"
    );

    let (code, run) = w.import(&[]);
    assert_eq!((code, &run["result"]), (0, &Value::from("ok")), "{run}");
    assert!(
        run["report"]["media_uploaded"].as_u64().unwrap() > 0,
        "{run}"
    );

    let mine = content(&w.vault(), &w.read_key());
    let theirs = reference(&w.base.path().join("reference"), &w.phone(), &w.signal);
    assert!(!mine.identities.is_empty() && !mine.media.is_empty());
    assert_eq!(mine.identities, theirs.identities, "the same text");
    assert_eq!(mine.media, theirs.media, "the same media");

    // Every attachment the archive holds comes back as the file Signal had.
    let (code, synced) = w.env.json(&["sync"]);
    assert_eq!(code, 0, "{synced}");
    let (code, rows) = w.env.json(&[
        "sql",
        "SELECT message, idx FROM attachments WHERE in_archive",
    ]);
    assert_eq!(code, 0, "{rows}");
    let rows = rows["rows"]["untrusted"].as_array().unwrap().clone();
    let on_phone: BTreeSet<[u8; 32]> = night
        .attachments
        .iter()
        .filter(|a| a.local_key.is_some())
        .map(|a| a.plaintext_hash)
        .collect();
    assert_eq!(rows.len(), on_phone.len(), "{rows:?}");
    let mut fetched = BTreeSet::new();
    let mut files = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let out = w.env.path(&format!("file-{i}"));
        let (code, doc) = w.env.json(&[
            "media",
            "get",
            &row[0].to_string(),
            "--index",
            &row[1].to_string(),
            "--out",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "{doc}");
        let hash: [u8; 32] = Sha256::digest(std::fs::read(&out).unwrap()).into();
        fetched.insert(hash);
        files.push((row[0].clone(), hash));
    }
    assert_eq!(fetched, on_phone);

    // A redaction of a message with a file no other message holds names the
    // file in its sealed note.
    let (message, photo) = files
        .iter()
        .find(|(_, h)| files.iter().filter(|(_, g)| g == h).count() == 1)
        .expect("a file of one message")
        .clone();
    let (_, m) = w.env.json(&[
        "sql",
        &format!("SELECT chat, author, sent_ms FROM messages WHERE id = {message}"),
    ]);
    let m = &m["rows"]["untrusted"][0];
    let key = w.base.path().join("archive-key");
    let (code, redacted) = w.env.owner(
        &key,
        &[
            "redact",
            "--chat",
            m[0].as_str().unwrap(),
            "--author",
            m[1].as_str().unwrap(),
            "--sent-ms",
            &m[2].to_string(),
            "--yes",
        ],
    );
    assert_eq!(code, 0, "{redacted}");
    let store = FolderStore::open(w.vault(), FolderMode::Vault).unwrap();
    let name = redacted["redaction"].as_str().unwrap();
    let st = proto::Statement::decode(
        store
            .get_statement("redaction", name, None)
            .unwrap()
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let body = proto::Redaction::decode(st.body.as_ref()).unwrap();
    let o = Owner::from_text(&std::fs::read_to_string(&key).unwrap()).unwrap();
    let rk = ReadKey::from_text(&w.read_key()).unwrap();
    let reader = rk
        .keys
        .iter()
        .find(|k| k.generation() == body.note_gen)
        .unwrap();
    let note = proto::RedactionNote::decode(
        inkluse_core::statement::open_note(reader, &o.tenant, name, &body.sealed_note)
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let named: BTreeSet<Vec<u8>> = note.file_hashes.iter().map(|h| h.to_vec()).collect();
    assert!(named.contains(&photo[..]), "{redacted}");
    assert_eq!(named.len(), body.blob_ids.len());

    // Nothing new: the next run writes no observation, and the redacted
    // message's file, still in Signal's backup, does not go up again.
    let (code, again) = w.import(&[]);
    assert_eq!(code, 0, "{again}");
    assert_eq!(again["report"]["observations_written"], 0, "{again}");
    assert_eq!(again["report"]["media_uploaded"], 0, "{again}");
}

/// Writes night `one` again as the next night's backup, each chat item
/// through `change`.
fn plant(w: &Importing, one: &Night, change: impl Fn(&mut signal::ChatItem)) {
    let key = BackupKey::from_bytes(w.signal.backup_key);
    let folder = Folder::locate(
        PathSource::new(w.phone()),
        Limits {
            frame_bytes: 1 << 24,
            decompressed_bytes: 1 << 32,
        },
    )
    .unwrap();
    let Opened::Ready(mut s) = folder.open(&one.snapshot, &key).unwrap() else {
        panic!("night one is complete");
    };
    let time = one.backup_time_ms + DAY_MS;
    let mut info = signal::BackupInfo::decode(s.backup_info()).unwrap();
    info.backup_time_ms = time;
    let mut frames = vec![info.encode_to_vec()];
    frames.extend(s.frames().unwrap().map(|f| {
        let b = f.unwrap();
        let mut fr = signal::Frame::decode(b.as_slice()).unwrap();
        match &mut fr.item {
            Some(frame::Item::ChatItem(i)) => {
                change(i);
                fr.encode_to_vec()
            }
            _ => b,
        }
    }));
    let manifest: Option<Vec<String>> = s
        .manifest()
        .unwrap()
        .map(|m| m.map(|n| n.unwrap()).collect());
    inkluse_signal_backup::write::Writer::new(
        &w.phone(),
        BackupKey::from_bytes(w.signal.backup_key),
        inkluse_signal_backup::write::backup_id(&key, &w.signal.aci),
        [9; 32],
    )
    .unwrap()
    .snapshot(
        &inkluse_fixtures::signal_folder::snapshot_name(time),
        frames,
        manifest.as_deref(),
    )
    .unwrap();
}

/// Every string of `v`, keys included.
fn strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        Value::Object(o) => o.iter().for_each(|(k, x)| {
            out.push(k.clone());
            strings(x, out);
        }),
        _ => {}
    }
}

/// A computer whose Signal folder holds night 1 again as the next night,
/// with one message naming an author the snapshot does not define.
fn one_refused_frame() -> Importing {
    let w = Importing::new();
    let one = w.signal.write_night(1, &NONE, Shape::Complete).unwrap();
    let planted = std::cell::Cell::new(false);
    plant(&w, &one, |i| {
        if !planted.replace(true) {
            i.author_id = 999_999;
        }
    });
    w
}

#[test]
fn a_frame_the_reader_refuses_is_counted_in_both_outputs() {
    let w = one_refused_frame();
    let (code, run) = w.import(&[]);
    assert_eq!(code, 0, "{run}");
    assert_eq!(
        (&run["result"], &run["reason"]),
        (&Value::from("ok"), &Value::from("frames_left_out")),
        "{run}"
    );
    assert_eq!(run["report"]["frames_refused"], 1, "{run}");

    let w = one_refused_frame();
    let (code, text, err) = w.env.run(&["import", w.phone().to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    assert!(text.contains("reason: frames_left_out"), "{text}");
    assert!(text.contains("frames_refused: 1"), "{text}");
}

#[test]
fn debug_changed_names_the_field_that_tripped_the_breaker_and_no_content() {
    let w = Importing::new();
    let one = w.signal.write_night(1, &NONE, Shape::Complete).unwrap();
    assert_eq!(w.import(&[]).0, 0);
    let (code, none) = w.env.json(&["debug", "changed"]);
    assert_eq!(code, 0, "{none}");
    assert_eq!(none["paths"], Value::Array(vec![]));

    // Every incoming message's received time moves: a field Signal would
    // rewrite every night.
    plant(&w, &one, |i| {
        if let Some(chat_item::DirectionalDetails::Incoming(d)) = &mut i.directional_details {
            d.date_received += 1;
        }
    });
    let (code, tripped) = w.import(&[]);
    assert_eq!(code, 5, "{tripped}");
    assert_eq!(
        (&tripped["result"], &tripped["reason"]),
        (&Value::from("failed"), &Value::from("breaker"))
    );
    let (_, table, _) = w.env.run(&["debug", "changed"]);
    assert!(table.contains("dateReceived"), "{table}");

    let (code, changed) = w.env.json(&["debug", "changed"]);
    assert_eq!(code, 0, "{changed}");
    let sample = changed["breakers"][0]["sample_size"].as_u64().unwrap();
    assert!(sample > 0);
    assert_eq!(changed["messages"].as_u64(), Some(sample), "{changed}");
    assert_eq!(
        changed["paths"],
        serde_json::json!([{
            "path": "ChatItem.IncomingMessageDetails.1",
            "field": "dateReceived",
            "messages": sample,
        }]),
        "only the planted field"
    );
    // Content-free: besides the fixed notice, every string of the document
    // is a name (a key, a kind, a field path), never text with spaces.
    let mut all = Vec::new();
    strings(&changed, &mut all);
    let notice = changed["notice"].as_str().unwrap();
    for s in all.iter().filter(|s| *s != notice) {
        assert!(
            s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-')),
            "{s}"
        );
    }

    let (code, past) = w.import(&["--past-breaker"]);
    assert_eq!((code, &past["result"]), (0, &Value::from("ok")), "{past}");
}
