//! What the local status says after runs that could not do their work: a
//! failure of the phone itself, a folder whose permission was withdrawn, a
//! diagnostic read after the app was ended, how long a state that needs the
//! person has stood, and a cancel that came when no run was in progress.

mod support;

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use inkluse_fixtures::signal_folder::{DAY_MS, Shape};
use inkluse_import::{AccessWithdrawn, ImportOptions, Keys, Mode, Reason, RunResult};
use inkluse_signal_backup::{Entry, PathSource, Source, SourceFile};
use support::*;

const IMPORT: Mode = Mode::Import(ImportOptions {
    metered_ok: true,
    budget: None,
    past_breaker: false,
    skip_disappearing: false,
});

fn now() -> i64 {
    inkluse_client::now_ms()
}

#[test]
fn a_run_that_fails_on_this_phone_is_said_by_the_status_and_notifies() {
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);

    // The writer's directory cannot be opened: storage, not the archive.
    let writer = w.tmp.path().join("state/writer");
    let kept = w.tmp.path().join("writer-kept");
    std::fs::rename(&writer, &kept).unwrap();
    std::fs::write(&writer, b"").unwrap();
    let out = w.try_run(&*w.open_store(), &(), IMPORT);
    assert!(
        matches!(out, Err(inkluse_import::Error::Storage(_))),
        "{out:?}"
    );
    let s = w.importer.status(now()).unwrap();
    assert_eq!(
        (s.last_result, s.reason, s.notify.needs_you),
        (
            Some(RunResult::Failed),
            Some(Reason::StorageFailed),
            Some(Reason::StorageFailed)
        )
    );
    let d = s.diagnostic.expect("the failure's text");
    assert!(d.contains("state directory"), "{d}");
    // The diagnostic names the kind, never where the state directory is.
    let dir = w.tmp.path().to_string_lossy().into_owned();
    assert!(!d.contains(&dir), "{d}");

    // A key that does not parse is its own reason.
    std::fs::remove_file(&writer).unwrap();
    std::fs::rename(&kept, &writer).unwrap();
    let (_, ds, sk) = w.keys();
    let out = w.importer.run(
        &Keys {
            read_key: "inkluse-read-key-1-damaged",
            device_secret: &ds,
            signal_backup_key: &sk,
        },
        PathSource::new(w.phone()),
        &*w.open_store(),
        &(),
        IMPORT,
    );
    assert!(
        matches!(out, Err(inkluse_import::Error::InvalidKey(_))),
        "{out:?}"
    );
    let s = w.importer.status(now()).unwrap();
    assert_eq!(s.notify.needs_you, Some(Reason::InvalidKey));

    // A check that fails so leaves the status of the imports alone.
    let check = w.importer.run(
        &Keys {
            read_key: "not a read key",
            device_secret: &ds,
            signal_backup_key: &sk,
        },
        PathSource::new(w.phone()),
        &*w.open_store(),
        &(),
        Mode::Check,
    );
    assert!(check.is_err());
    assert_eq!(
        w.importer.status(now()).unwrap().reason,
        Some(Reason::InvalidKey)
    );

    // Once the phone is fine again, so is the status.
    let out = w.run(IMPORT);
    assert_eq!(out.result, RunResult::Ok);
    let s = w.importer.status(now()).unwrap();
    assert_eq!((s.reason, s.notify.needs_you), (None, None));
    assert_eq!(s.diagnostic, None);
}

#[test]
fn the_diagnostic_of_a_failed_night_is_there_after_the_app_was_ended() {
    let mut w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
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
    assert_eq!(out.reason, Some(Reason::UnreadableBackup));
    let made = out.diagnostic.expect("a diagnostic");

    w.restart();
    let s = w.importer.status(now()).unwrap();
    assert_eq!(s.diagnostic.as_deref(), Some(made.as_str()));

    // A later run that ends without a diagnostic of its own keeps it.
    w.importer.cancel();
    assert_eq!(w.run(IMPORT).reason, Some(Reason::Cancelled));
    assert_eq!(
        w.importer.status(now()).unwrap().diagnostic.as_deref(),
        Some(made.as_str())
    );
}

#[test]
fn a_state_that_needs_the_person_is_due_from_when_it_began_and_again_while_it_stands() {
    let w = World::with(
        Vault::Folder,
        inkluse_fixtures::signal_folder::Profile::standard(),
        &[("notify_repeat_hours", 50.into())],
    );
    w.night(1, &CHANGES, Shape::Complete);
    let (_, ds, sk) = w.keys();
    let damaged = || {
        let before = now();
        let _ = w.importer.run(
            &Keys {
                read_key: "inkluse-read-key-1-damaged",
                device_secret: &ds,
                signal_backup_key: &sk,
            },
            PathSource::new(w.phone()),
            &*w.open_store(),
            &(),
            IMPORT,
        );
        before
    };
    let first = damaged();
    let s = w.importer.status(now()).unwrap();
    let since = s.notify.needs_you_at_ms.expect("due");
    assert!(since >= first, "{since} {first}");
    assert_eq!(s.notify.repeat_every_ms, 50 * 3_600_000);

    std::thread::sleep(Duration::from_millis(5));
    damaged();
    let s = w.importer.status(now()).unwrap();
    assert_eq!(
        s.notify.needs_you_at_ms,
        Some(since),
        "the same state, standing on"
    );

    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let s = w.importer.status(now()).unwrap();
    assert_eq!((s.notify.needs_you, s.notify.needs_you_at_ms), (None, None));
    let after = damaged();
    let s = w.importer.status(now()).unwrap();
    assert!(
        s.notify.needs_you_at_ms.unwrap() >= after,
        "standing again, from now"
    );
}

/// The phone's folder, with every listing answered by `error`.
struct Refusing {
    inner: PathSource,
    error: fn() -> io::Error,
}

impl Source for Refusing {
    fn list(&self, _: &str) -> io::Result<Vec<Entry>> {
        Err((self.error)())
    }

    fn open(&self, path: &str) -> io::Result<Box<dyn SourceFile>> {
        self.inner.open(path)
    }
}

#[test]
fn a_withdrawn_folder_permission_is_not_taken_for_a_locked_phone() {
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    let (rk, ds, sk) = w.keys();
    let run = |error: fn() -> io::Error| {
        w.importer
            .run(
                &Keys {
                    read_key: &rk,
                    device_secret: &ds,
                    signal_backup_key: &sk,
                },
                Refusing {
                    inner: PathSource::new(w.phone()),
                    error,
                },
                &*w.open_store(),
                &(),
                IMPORT,
            )
            .unwrap()
    };
    let out = run(AccessWithdrawn::error);
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Failed, Some(Reason::FolderAccessLost))
    );
    assert_eq!(
        w.importer.status(now()).unwrap().notify.needs_you,
        Some(Reason::FolderAccessLost)
    );
    let out = run(|| io::Error::from(io::ErrorKind::PermissionDenied));
    assert_eq!(out.reason, Some(Reason::CannotReadWhileLocked));
}

#[test]
fn a_cancel_with_no_run_in_progress_ends_only_a_run_that_starts_at_once() {
    let base = Instant::now();
    let seconds = Arc::new(AtomicU64::new(0));
    let s = seconds.clone();
    let clock: inkluse_import::Clock =
        Arc::new(move || base + Duration::from_secs(s.load(Ordering::Relaxed)));
    let w = World::new(Vault::Folder).clocked(&[("cancel_hold_seconds", 10.into())], clock);
    w.night(1, &CHANGES, Shape::Complete);

    // A cancel for a run that already returned.
    w.importer.cancel();
    seconds.store(11, Ordering::Relaxed);
    let out = w.run(IMPORT);
    assert_eq!((out.result, out.reason), (RunResult::Ok, None));

    // A cancel that races the start of a run.
    w.night(2, &CHANGES, Shape::Complete);
    w.importer.cancel();
    seconds.store(20, Ordering::Relaxed);
    let out = w.run(IMPORT);
    assert_eq!(out.reason, Some(Reason::Cancelled));
}

#[test]
fn forgetting_the_device_keeps_what_the_import_does_not_own() {
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let state = w.tmp.path().join("state");
    std::fs::write(state.join("memory.json"), b"{}").unwrap();

    w.importer.forget_device().unwrap();
    assert!(state.join("memory.json").exists());
    assert!(!state.join("writer").exists());
    assert!(!state.join("index.db").exists());
    assert_eq!(w.importer.status(now()).unwrap().last_result, None);
}

#[test]
fn a_backup_android_is_still_writing_is_said_and_the_newest_complete_one_is_read() {
    let w = World::new(Vault::Folder);
    // Signal for Android writes its first backup under a `-tmp` name.
    let first = w.night(1, &CHANGES, Shape::AndroidWriting);
    assert!(first.snapshot.ends_with("-tmp"));
    let out = w.run(Mode::Check);
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Waiting, Some(Reason::SignalStillWriting))
    );
    let one = w.night(1, &CHANGES, Shape::Complete);
    std::fs::remove_dir_all(w.phone().join("SignalBackups").join(&first.snapshot)).unwrap();
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);

    // The next one, while it is written: the archived one stays, and the
    // run says why nothing newer came.
    let two = w.night(2, &CHANGES, Shape::AndroidWriting);
    let out = w.run(IMPORT);
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Ok, Some(Reason::SignalStillWriting))
    );
    assert_eq!(
        out.report.snapshot_written_at_ms,
        Some(one.backup_time_ms as i64)
    );
    assert_eq!(
        w.importer.status(now()).unwrap().reason,
        Some(Reason::SignalStillWriting)
    );
    std::fs::remove_dir_all(w.phone().join("SignalBackups").join(&two.snapshot)).unwrap();
    w.night(2, &CHANGES, Shape::Complete);
    let out = w.run(IMPORT);
    assert_eq!((out.result, out.reason), (RunResult::Ok, None));
}

#[test]
fn runs_the_system_ends_before_they_get_further_ask_for_the_app_and_a_persons_cancel_does_not() {
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    // The person stops a run before it gets anywhere, twice.
    for _ in 0..2 {
        w.importer.cancel();
        assert_eq!(w.run(IMPORT).reason, Some(Reason::Cancelled));
    }
    // The system ends a run before it gets anywhere, and the next.
    w.importer.expire();
    assert_eq!(w.run(IMPORT).reason, Some(Reason::Cancelled));
    w.importer.expire();
    let out = w.run(IMPORT);
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Unfinished, Some(Reason::BudgetTooShort))
    );
    assert_eq!(
        w.importer.status(now()).unwrap().notify.needs_you,
        Some(Reason::BudgetTooShort)
    );

    // One the system ends after it got further does not count.
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    w.importer.expire();
    assert_eq!(w.run(IMPORT).reason, Some(Reason::Cancelled));
    let further = OnPhase {
        phase: inkluse_import::Phase::Media,
        f: || w.importer.expire(),
    };
    let out = w.run_with(&further, IMPORT);
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Unfinished, Some(Reason::Cancelled))
    );
}

#[test]
fn a_full_archive_is_said_with_the_vaults_numbers_until_a_run_goes_through() {
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);

    // The first look tells the room against the attachments: a vault with a
    // quota states it, a folder vault has none.
    let look = w.run_through(
        &*flaky(&w, 0, Cut::Full("quota_exceeded")),
        &(),
        Mode::Check,
    );
    let look = look.report.first_look.expect("a complete snapshot");
    assert!(look.attachment_bytes > 0);
    assert_eq!(look.archive_room, Some(FULL_AT));
    let plain = w.run(Mode::Check).report.first_look.unwrap();
    assert_eq!(plain.archive_room, None);

    // The vault answers the first write with no room for the archive.
    let out = w.run_through(&*flaky(&w, 1, Cut::Full("quota_exceeded")), &(), IMPORT);
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Failed, Some(Reason::ArchiveFull)),
        "{out:?}"
    );
    let s = w.importer.status(now()).unwrap();
    assert_eq!(s.notify.needs_you, Some(Reason::ArchiveFull));
    let full = s.archive_full.expect("the vault's answer");
    assert_eq!(
        (full.code.as_str(), full.room),
        ("quota_exceeded", Some(FULL_AT))
    );

    // A full disk at the vault is the same state, without the archive's
    // numbers, which would not explain it.
    let out = w.run_through(&*flaky(&w, 1, Cut::Full("storage_full")), &(), IMPORT);
    assert_eq!(out.reason, Some(Reason::ArchiveFull), "{out:?}");
    let full = w.importer.status(now()).unwrap().archive_full.unwrap();
    assert_eq!((full.code.as_str(), full.room), ("storage_full", None));

    // Once there is room, the next run archives what waited.
    let next = w.run(IMPORT);
    assert_eq!(
        (next.result, next.reason),
        (RunResult::Ok, None),
        "{next:?}"
    );
    let s = w.importer.status(now()).unwrap();
    assert_eq!((s.archive_full, s.notify.needs_you), (None, None));
}

#[test]
fn a_run_the_app_does_not_start_is_said_by_the_status_and_notifies() {
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);

    w.importer
        .remember_refusal(Reason::SignedOut, "no sign-in stored")
        .unwrap();
    let s = w.importer.status(now()).unwrap();
    assert_eq!(
        (s.last_result, s.reason, s.notify.needs_you),
        (
            Some(RunResult::Failed),
            Some(Reason::SignedOut),
            Some(Reason::SignedOut)
        )
    );
    assert!(s.diagnostic.unwrap().contains("no sign-in stored"));

    // Before any run, as an app that never got to its first.
    let fresh = World::new(Vault::Folder);
    fresh
        .importer
        .remember_refusal(Reason::InvalidKey, "no device secret in the keychain")
        .unwrap();
    let s = fresh.importer.status(now()).unwrap();
    assert_eq!(s.notify.needs_you, Some(Reason::InvalidKey));
    assert!(s.notify.needs_you_at_ms.is_some());
}
