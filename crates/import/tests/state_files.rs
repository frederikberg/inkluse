//! The state directory as an earlier version left it is read by this one,
//! and a state file that does not parse never stops a run.
//!
//! `tests/fixtures/state-<version>/` holds the files an import of that
//! version left after two runs over one night of the fixture backup, the
//! owner acts' memory beside them, and the test keys of that invented
//! archive. Written by `INKLUSE_WRITE_STATE_FIXTURES=1 cargo test -p
//! inkluse-import --test state_files` into the newest of [`VERSIONS`] only,
//! and only when a version ships a change to one of these files (it is
//! added to the list first): the files of each released version stay as
//! they are.

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use inkluse_client::read_key::ReadKey;
use inkluse_client::status::Memory;
use inkluse_client::store::folder::{FolderMode, FolderStore};
use inkluse_client::writer::{DeviceWriter, WriterConfig};
use inkluse_core::sig::Signer;
use inkluse_fixtures::signal_folder::{DAY_MS, Shape};
use inkluse_import::{ImportOptions, Mode, Reason, RunResult};
use support::*;

const IMPORT: Mode = Mode::Import(ImportOptions {
    metered_ok: true,
    budget: None,
    past_breaker: false,
    skip_disappearing: false,
});

/// The versions whose state directory is frozen, oldest first.
const VERSIONS: [&str; 2] = ["0.2", "0.2.1"];

fn fixture(version: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/state-{version}"))
}

/// The files of the frozen state directory, relative to it; a version
/// leaves those it writes (`writer/local.salt` only up to 0.2.1).
const FILES: [&str; 7] = [
    "import.json",
    "passes.json",
    "memory.json",
    "writer/writer.json",
    "writer/outbox.seg",
    "writer/directory.stmt",
    "writer/local.salt",
];

#[test]
fn write_state_fixtures() {
    if std::env::var_os("INKLUSE_WRITE_STATE_FIXTURES").is_none() {
        return;
    }
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    // A second, idle run: the outbox keeps only what it wrote.
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let state = w.tmp.path().join("state");
    let mut memory = Memory::new(&w.owner.owner_anchor);
    inkluse_client::owner::look(&w.vault_store(), &w.owner, &mut memory).unwrap();
    memory.save(&state.join("memory.json")).unwrap();

    let out = fixture(VERSIONS[VERSIONS.len() - 1]);
    std::fs::create_dir_all(out.join("writer")).unwrap();
    for f in FILES.iter().filter(|f| state.join(f).exists()) {
        std::fs::copy(state.join(f), out.join(f)).unwrap();
    }
    let (read_key, device_secret, _) = w.keys();
    let keys = serde_json::json!({
        "read_key": read_key,
        "device_secret": inkluse_core::text::hex_encode(&device_secret),
    });
    std::fs::write(
        out.join("keys.json"),
        serde_json::to_string_pretty(&keys).unwrap() + "\n",
    )
    .unwrap();
}

/// The frozen state directory of `version`, copied into `w`'s, and its keys.
fn frozen(w: &World, version: &str) -> (String, Signer) {
    let state = w.tmp.path().join("state");
    std::fs::create_dir_all(state.join("writer")).unwrap();
    for f in FILES.iter().filter(|f| fixture(version).join(f).exists()) {
        std::fs::copy(fixture(version).join(f), state.join(f)).unwrap();
    }
    let keys: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture(version).join("keys.json")).unwrap())
            .unwrap();
    let secret = inkluse_core::text::hex_decode(keys["device_secret"].as_str().unwrap()).unwrap();
    (
        keys["read_key"].as_str().unwrap().to_owned(),
        Signer::from_secret_bytes(&secret).unwrap(),
    )
}

#[test]
fn the_files_an_earlier_version_left_are_read_by_this_one() {
    for version in VERSIONS {
        files_of(version);
    }
}

fn files_of(version: &str) {
    let w = World::new(Vault::Folder);
    let (read_key, signer) = frozen(&w, version);
    let state = w.tmp.path().join("state");

    // import.json: the status of two good runs.
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!((s.last_result, s.reason), (Some(RunResult::Ok), None));
    assert!(s.phone_clock_ms.is_some() && s.source_clock_ms.is_some());

    // writer/: the writer opens it and finds its seal.
    let rk = ReadKey::from_text(&read_key).unwrap();
    let vault = FolderStore::create(
        w.tmp.path().join("frozen-vault"),
        &rk.owner_anchor,
        FolderMode::Vault,
    )
    .unwrap();
    let writer = DeviceWriter::open(
        &state.join("writer"),
        &vault,
        &signer,
        rk.keys.clone(),
        WriterConfig {
            software: "test".into(),
            batch_bytes: 1 << 20,
            seal_every_ms: 7 * 86_400_000,
        },
    )
    .unwrap_or_else(|e| panic!("{version}: {e}"));
    let ws = writer.status();
    assert_eq!(ws.device, signer.key_set().device_id());
    assert!(ws.newest_seal_wall_ms.is_some());

    // memory.json: the device list the owner acts verified.
    let memory = Memory::load(&state.join("memory.json"), &rk.owner_anchor).unwrap();
    assert!(memory.directory().is_some());

    // passes.json is the library's own: its unit tests read it.
}

#[test]
fn state_files_this_version_cannot_read_never_stop_a_run() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let state = w.tmp.path().join("state");
    let json = |name: &str| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(state.join(name)).unwrap()).unwrap()
    };

    // A reason a later version wrote reads as none.
    let mut st = json("import.json");
    st["last_reason"] = "quota_full".into();
    st["needs_you"] = serde_json::json!({"reason": "quota_full", "since_ms": 1});
    std::fs::write(state.join("import.json"), st.to_string()).unwrap();
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!((s.reason, s.notify.needs_you), (None, None));
    assert_eq!(s.last_result, Some(RunResult::Ok));

    // A pass record and a run-state file that do not parse: the run goes
    // on, and the run state is set aside and its clocks rebuilt, which a
    // run that gets nowhere shows.
    plant(&w, &one, one.backup_time_ms + DAY_MS, &mut |f| f);
    std::fs::write(state.join("passes.json"), b"{\"tag\": 7").unwrap();
    std::fs::write(state.join("import.json"), b"\x00not json").unwrap();
    let nowhere = Mode::Import(ImportOptions {
        budget: Some(std::time::Duration::ZERO),
        ..match IMPORT {
            Mode::Import(o) => o,
            Mode::Check => unreachable!(),
        }
    });
    let out = w.run(nowhere);
    assert_eq!(out.reason, Some(Reason::BudgetSpent), "{out:?}");
    assert_eq!(
        std::fs::read(state.join("import.json.unreadable")).unwrap(),
        b"\x00not json"
    );
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.source_clock_ms, Some(one.backup_time_ms as i64));
    let out = w.run(IMPORT);
    assert_eq!((out.result, out.reason), (RunResult::Ok, None), "{out:?}");
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(
        s.source_clock_ms,
        Some((one.backup_time_ms + DAY_MS) as i64)
    );

    // A run state that does not parse is not written over by a failure on
    // this phone either: it is set aside, and the failure is said.
    std::fs::write(state.join("import.json"), b"[").unwrap();
    w.importer
        .remember_refusal(Reason::SignedOut, "no sign-in stored")
        .unwrap();
    assert_eq!(
        std::fs::read(state.join("import.json.unreadable")).unwrap(),
        b"["
    );
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.reason, Some(Reason::SignedOut));
}

#[test]
fn a_computer_that_imports_keeps_no_chat_identifier_in_clear() {
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    let mut copy = {
        let rk = ReadKey::from_text(&w.read_key).unwrap();
        inkluse_replica::Replica::open_full(&w.tmp.path().join("copy.db"), &rk.keys).unwrap()
    };
    let (rk, ds, sk) = w.keys();
    let out = w
        .importer
        .run_on(
            &mut copy,
            &inkluse_import::Keys {
                read_key: &rk,
                device_secret: &ds,
                signal_backup_key: &sk,
            },
            inkluse_signal_backup::PathSource::new(w.phone()),
            &*w.open_store(),
            &(),
            IMPORT,
        )
        .unwrap();
    assert_eq!(out.result, RunResult::Ok, "{out:?}");
    drop(copy);
    let state = w.tmp.path().join("state");
    assert!(state.join("passes.json").exists());

    // Every chat's identifier: text form, its value alone, its bytes.
    let mut needles: Vec<Vec<u8>> = Vec::new();
    for (chat, ..) in &w.archive().messages {
        let text = inkluse_model::stable::text(chat);
        if let Some((_, value)) = text.split_once(':') {
            needles.push(value.as_bytes().to_vec());
        }
        needles.push(text.into_bytes());
        if let Some(raw) = chat.id.as_ref().and_then(raw_id) {
            needles.push(raw);
        }
    }
    needles.retain(|n| n.len() >= 8);
    assert!(!needles.is_empty());
    let mut files = vec![w.tmp.path().join("copy.db")];
    let mut dirs = vec![state.clone()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p)
            } else {
                files.push(p)
            }
        }
    }
    for f in &files {
        let bytes = std::fs::read(f).unwrap();
        for n in &needles {
            assert!(
                !bytes.windows(n.len()).any(|w| w == n.as_slice()),
                "{} holds {:?} in clear",
                f.display(),
                String::from_utf8_lossy(n)
            );
        }
    }
    for name in ["import.json", "passes.json"] {
        let mode = std::fs::metadata(state.join(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{name}: {mode:o}");
    }
}

/// The bytes of an identifier that has bytes.
fn raw_id(id: &inkluse_core::proto::stable_id::Id) -> Option<Vec<u8>> {
    use inkluse_core::proto::stable_id::Id;
    match id {
        Id::Aci(b) | Id::Pni(b) | Id::Group(b) | Id::DistributionList(b) | Id::CallLink(b) => {
            Some(b.to_vec())
        }
        _ => None,
    }
}
