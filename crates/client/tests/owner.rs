//! The owner's acts on one archive key, against the mock vault: enrolment
//! that creates the archive and repeats harmlessly, the answers about other
//! devices, rotation and the read keys it leaves behind, and the memory.

mod support;

use std::time::Duration;

use inkluse_client::Error;
use inkluse_client::mock::{Gate, MockVault};
use inkluse_client::owner::{
    self, OtherAction, Owner, enrol, issue_read_key, look, new_archive_key, retire, rotate,
    same_archive_key,
};
use inkluse_client::read_key::ReadKey;
use inkluse_client::status::Memory;
use inkluse_client::store::Store;
use inkluse_client::store::folder::{FolderMode, FolderStore};
use inkluse_client::store::http::{HttpStore, StaticToken, list_tenants};
use inkluse_client::writer::DeviceWriter;
use inkluse_core::directory::{Revocation, VerifiedDirectory};
use inkluse_core::record::Kind;
use inkluse_core::text::b64url_encode;
use support::*;

/// A bearer token shaped like the identity provider's: a JWT naming the
/// issuer and subject a claim carries.
fn token() -> String {
    let claims = b64url_encode(br#"{"iss":"https://id.example","sub":"phone-owner"}"#);
    format!("e30.{claims}.sig")
}

fn owner() -> Owner {
    Owner::new(world().root.clone())
}

fn vault(dir: &std::path::Path) -> (MockVault, HttpStore) {
    let v = MockVault::start_empty(dir, &world().oa, &token(), Gate::Unauthorized).unwrap();
    let s = HttpStore::new(
        &v.url(),
        world().oa,
        Box::new(StaticToken(token())),
        Duration::from_secs(30),
    );
    (v, s)
}

fn directory(store: &dyn Store) -> VerifiedDirectory {
    let latest = inkluse_client::directory::current_version(store)
        .unwrap()
        .unwrap();
    inkluse_client::directory::fetch_versions(store, &world().oa, None, 0, latest)
        .unwrap()
        .pop()
        .unwrap()
        .0
}

#[test]
fn archive_key_text_forms() {
    let k = new_archive_key();
    assert!(k.starts_with("inkluse-archive-key-1."));
    assert!(same_archive_key(&k, &format!(" {}\n", *k)));
    assert!(!same_archive_key(&k, &new_archive_key()));
    assert!(!same_archive_key(&k, "inkluse-archive-key-1.garbage"));
    let o = Owner::from_text(&k).unwrap();
    assert!(o.anchor_text().starts_with("inkluse-anchor-1."));
    assert!(Owner::from_text(&k.replace("key-1", "key-2")).is_err());
}

#[test]
fn enrolment_creates_the_archive_and_repeated_changes_nothing() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let (v, s) = vault(&tmp.path().join("vault"));
    let o = owner();
    let mut memory = Memory::new(&w.oa);
    assert!(!look(&s, &o, &mut memory).unwrap().exists);
    assert!(
        list_tenants(&v.url(), &StaticToken(token()), Duration::from_secs(30))
            .unwrap()
            .is_empty()
    );

    let first = enrol(&s, &o, &w.a.key_set(), &[], &mut memory, T0).unwrap();
    assert_eq!(
        (first.device_id, first.directory_version, first.generation),
        (w.a_id(), 1, 1)
    );
    let read_key = ReadKey::from_text(&first.read_key).unwrap();
    assert_eq!(read_key.owner_anchor, w.oa);
    assert_eq!(read_key.vault, v.url());
    assert_eq!(read_key.floor.unwrap().version, 1);
    // The creator is the archive's admin; the listing says when it was made.
    let listed = list_tenants(&v.url(), &StaticToken(token()), Duration::from_secs(30)).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        (listed[0].owner_anchor, listed[0].role.as_str()),
        (w.oa, "admin")
    );
    assert!(listed[0].created_at_ms.is_some());

    let members = v.members();
    let again = enrol(&s, &o, &w.a.key_set(), &[], &mut memory, T0 + HOUR).unwrap();
    assert_eq!(again.directory_version, 1, "nothing new is signed");
    assert_eq!(
        inkluse_client::directory::current_version(&s).unwrap(),
        Some(1)
    );
    assert_eq!(v.members(), members);
    let state = look(&s, &o, &mut memory).unwrap();
    assert_eq!((state.directory_version, state.generation), (1, 1));
    assert_eq!(state.devices.len(), 1);
    assert!(state.devices[0].watched);
    assert_eq!(state.devices[0].enrolled_at_ms, T0);

    // Another device joins; the first goes out of use, and stays enrolled.
    let second = enrol(
        &s,
        &o,
        &w.b.key_set(),
        &[(w.a_id(), OtherAction::StopWatching)],
        &mut memory,
        T0 + 2 * HOUR,
    )
    .unwrap();
    assert_eq!((second.directory_version, second.generation), (2, 1));
    let d = directory(&s);
    assert!(!d.device(&w.a_id()).unwrap().watched);
    assert!(d.device(&w.a_id()).unwrap().revoked.is_none());
    assert!(d.device(&w.b_id()).unwrap().watched);
}

#[test]
fn a_look_says_what_software_each_device_writes() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let (_v, s) = vault(&tmp.path().join("vault"));
    let o = owner();
    let mut memory = Memory::new(&w.oa);
    enrol(&s, &o, &w.a.key_set(), &[], &mut memory, T0).unwrap();
    let enrolled = enrol(&s, &o, &w.b.key_set(), &[], &mut memory, T0 + MIN).unwrap();
    let keys = ReadKey::from_text(&enrolled.read_key).unwrap().keys;
    let software = |look: &owner::ArchiveState| {
        [w.a_id(), w.b_id()].map(|id| {
            look.devices
                .iter()
                .find(|d| d.id == id)
                .unwrap()
                .software
                .clone()
        })
    };
    assert_eq!(software(&look(&s, &o, &mut memory).unwrap()), [None, None]);

    let mut now = T0 + HOUR;
    for (name, key, software) in [("a", &w.a, "test 0"), ("b", &w.b, "other 2")] {
        let sd = writer_dir(tmp.path(), name);
        let cfg = inkluse_client::writer::WriterConfig {
            software: software.into(),
            ..config()
        };
        let mut wr = DeviceWriter::open(&sd, &s, key, keys.clone(), cfg).unwrap();
        wr.start(now).unwrap();
        write(&mut wr, name, 2, &mut now);
        wr.finish(RunEnd::Finished, now).unwrap();
    }
    assert_eq!(
        software(&look(&s, &o, &mut memory).unwrap()),
        [Some("test 0".to_string()), Some("other 2".to_string())]
    );
}

#[test]
fn enrolment_with_revoke_starts_a_new_generation_and_names_the_last_seal() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let (_v, s) = vault(&tmp.path().join("vault"));
    let o = owner();
    let mut memory = Memory::new(&w.oa);
    let enrolled = enrol(&s, &o, &w.a.key_set(), &[], &mut memory, T0).unwrap();
    let keys = ReadKey::from_text(&enrolled.read_key).unwrap().keys;

    // Device a seals one run and leaves more under a mark.
    let sd = writer_dir(tmp.path(), "a");
    let mut wr = DeviceWriter::open(&sd, &s, &w.a, keys, config()).unwrap();
    let mut now = T0;
    wr.start(now).unwrap();
    write(&mut wr, "sealed", 2, &mut now);
    wr.finish(RunEnd::Finished, now).unwrap();
    let seal = records_of(&s, &w.a_id()).pop().unwrap();
    assert_eq!(
        inkluse_core::record::Header::parse(&seal).unwrap().kind,
        Kind::Seal
    );
    wr.start(now + MIN).unwrap();
    write(&mut wr, "after", 2, &mut now);
    drop(wr);

    // Device a is lost; b is enrolled in its place.
    let state = look(&s, &o, &mut memory).unwrap();
    let a = state.devices.iter().find(|d| d.id == w.a_id()).unwrap();
    assert_eq!(
        a.records_after_last_seal, None,
        "the mark is in a later epoch"
    );
    let replaced = enrol(
        &s,
        &o,
        &w.b.key_set(),
        &[(w.a_id(), OtherAction::Revoke)],
        &mut memory,
        now + HOUR,
    )
    .unwrap();
    assert_eq!((replaced.directory_version, replaced.generation), (2, 2));
    let d = directory(&s);
    let h = inkluse_core::record::Header::parse(&seal).unwrap();
    assert_eq!(
        d.device(&w.a_id()).unwrap().revoked,
        Some(Revocation::LastValidSeal {
            generation: h.generation,
            epoch: h.epoch,
            seq: h.seq,
            rh: inkluse_core::record::rh(&seal).unwrap(),
        })
    );
    assert_eq!(d.generations, [(1, false), (2, true)]);
    let rk = ReadKey::from_text(&replaced.read_key).unwrap();
    assert_eq!(
        rk.keys.iter().map(|k| k.generation()).collect::<Vec<_>>(),
        [1, 2]
    );
    rk.check_current(&d).unwrap();
    // The revoked device cannot enrol again.
    assert!(matches!(
        enrol(&s, &o, &w.a.key_set(), &[], &mut memory, now + 2 * HOUR),
        Err(Error::WriterStopped(_))
    ));
}

#[test]
fn a_read_key_from_before_a_rotation_is_refused_for_the_new_generation() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let (_v, s) = vault(&tmp.path().join("vault"));
    let o = owner();
    let mut memory = Memory::new(&w.oa);
    let old = enrol(&s, &o, &w.a.key_set(), &[], &mut memory, T0)
        .unwrap()
        .read_key;
    let old = ReadKey::from_text(&old).unwrap();
    let new = rotate(&s, &o, &mut memory, T0 + HOUR).unwrap();
    assert_eq!((new.directory_version, new.generation), (2, 2));
    let d = directory(&s);
    assert!(matches!(
        old.check_current(&d),
        Err(Error::NoKeyForGeneration { generation: 2 })
    ));
    ReadKey::from_text(&new.read_key)
        .unwrap()
        .check_current(&d)
        .unwrap();
    // A writer holding the old read key stops with the same answer.
    let sd = writer_dir(tmp.path(), "a");
    let mut wr = DeviceWriter::open(&sd, &s, &w.a, old.keys.clone(), config()).unwrap();
    assert!(matches!(
        wr.start(T0 + 2 * HOUR),
        Err(Error::NoKeyForGeneration { generation: 2 })
    ));
    // Issuing signs nothing; the issued key reads every generation.
    let issued = issue_read_key(&s, &o, &mut memory, T0 + 3 * HOUR).unwrap();
    assert_eq!(issued.directory_version, 2);
    assert_eq!(ReadKey::from_text(&issued.read_key).unwrap().keys.len(), 2);
}

#[test]
fn owner_acts_refuse_a_device_list_below_the_memory() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let (_v, s) = vault(&tmp.path().join("vault"));
    let o = owner();
    let mut memory = Memory::new(&w.oa);
    enrol(&s, &o, &w.a.key_set(), &[], &mut memory, T0).unwrap();
    retire(
        &s,
        &o,
        &w.a_id(),
        OtherAction::StopWatching,
        &mut memory,
        T0 + HOUR,
    )
    .unwrap();
    assert_eq!(memory.directory().unwrap().version, 2);
    // A vault that shows version 1 again: the act stops, nothing is signed.
    let older = Wrap::new(&s);
    *older.directory_limit.lock().unwrap() = Box::new(|| Some(1));
    let place = Older(&older);
    assert!(matches!(
        enrol(&place, &o, &w.b.key_set(), &[], &mut memory, T0 + 2 * HOUR),
        Err(Error::Alarm(_))
    ));
    assert_eq!(
        inkluse_client::directory::current_version(&s).unwrap(),
        Some(2)
    );
}

/// A place whose store is a lying wrapper.
struct Older<'a, 'b>(&'a Wrap<'b>);

impl owner::Place for Older<'_, '_> {
    fn store(&self) -> &dyn Store {
        self.0
    }
    fn address(&self) -> String {
        String::new()
    }
    fn exists(&self) -> inkluse_client::Result<bool> {
        Ok(true)
    }
    fn create(&self, _: &Owner, _: i64) -> inkluse_client::Result<()> {
        Ok(())
    }
    fn allow_writer(&self, _: &inkluse_core::keys::DeviceId) -> inkluse_client::Result<()> {
        Ok(())
    }
}

#[test]
fn a_folder_vault_takes_the_same_acts() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let folder = FolderStore::create(tmp.path().join("folder"), &w.oa, FolderMode::Vault).unwrap();
    let o = owner();
    let mut memory = Memory::new(&w.oa);
    let created = owner::create(&folder, &o, &mut memory, T0).unwrap();
    assert_eq!((created.directory_version, created.generation), (1, 1));
    assert_eq!(ReadKey::from_text(&created.read_key).unwrap().vault, "");
    assert_eq!(
        owner::create(&folder, &o, &mut memory, T0 + HOUR)
            .unwrap()
            .directory_version,
        1,
        "an archive is created once"
    );
    enrol(&folder, &o, &w.a.key_set(), &[], &mut memory, T0 + HOUR).unwrap();
    let state = retire(
        &folder,
        &o,
        &w.a_id(),
        OtherAction::Revoke,
        &mut memory,
        T0 + 2 * HOUR,
    )
    .unwrap();
    assert_eq!((state.directory_version, state.generation), (3, 2));
    assert!(state.devices[0].revoked);
    assert_eq!(
        directory(&folder).device(&w.a_id()).unwrap().revoked,
        Some(Revocation::NoValidSeal),
        "a device that never sealed counts for nothing"
    );
}
