//! Import runs over the synthetic Signal folder, against a folder vault and
//! the mock vault: what a second night uploads, incomplete snapshots,
//! interruptions, budget and cancel.

mod support;

use std::time::Duration;

use inkluse_core::record::Kind;
use inkluse_fixtures::signal_folder::{LateDownload, Profile, Shape};
use inkluse_import::{ImportOptions, Mode, Phase, Reason, RunOutcome, RunResult};
use support::*;

pub const IMPORT: Mode = Mode::Import(ImportOptions {
    metered_ok: true,
    budget: None,
    past_breaker: false,
    skip_disappearing: false,
});

#[test]
fn a_second_night_uploads_only_what_changed() {
    // The file downloaded between the nights was offloaded before: its
    // frame differs in volatile fields only.
    let w = World::with(
        Vault::Mock,
        Profile {
            late_download: LateDownload::Offloaded,
            ..Profile::standard()
        },
        &[],
    );
    let one = w.night(1, &CHANGES, Shape::Complete);
    let first = w.run(IMPORT);
    assert_eq!(first.result, RunResult::Ok, "{first:?}");
    let after_one = w.archive();
    let (messages, _) = after_one.counts();
    assert_eq!(messages, one.messages);
    let on_phone = one
        .attachments
        .iter()
        .filter(|a| a.local_key.is_some())
        .count();
    assert_eq!(after_one.media.len(), on_phone);

    // Night 2: renumbered and reordered, every attachment under a new local
    // key (as after a reinstall), k new, c changed, v changed only in
    // volatile fields, and one attachment downloaded since night 1.
    let two = w.night(2, &CHANGES, Shape::Complete);
    let second = w.run(IMPORT);
    assert_eq!(second.result, RunResult::Ok, "{second:?}");
    let after_two = w.archive();
    assert!(after_two.findings_clean());
    let (m1, o1) = after_one.counts();
    let (m2, o2) = after_two.counts();
    let late = two.late_download.unwrap();
    // k + c; the one other new observation is night 2's BackupInfo, whose
    // backup time is new every night. The volatile-only messages and the
    // late download (it differs in volatile fields only) are known.
    assert_eq!(m2 - m1, CHANGES.new + CHANGES.changed);
    assert_eq!(o2 - o1, 1);
    assert_eq!(second.report.messages_new, CHANGES.new as u64);
    assert_eq!(second.report.messages_changed, CHANGES.changed as u64);

    // Re-keyed files upload nothing; the late download uploads once, and
    // an archived observation of its message names the file's hash.
    let late_hash = two
        .attachments
        .iter()
        .find(|a| a.message == late)
        .unwrap()
        .plaintext_hash;
    assert_eq!(
        after_two.media[after_one.media.len()..],
        [late_hash.to_vec()]
    );
    assert!(
        after_two
            .observations
            .iter()
            .any(|(_, message, raw)| *message && contains(raw, &late_hash))
    );

    // The report entry of each run, with the fields of the format.
    let r = after_two.reports.last().unwrap();
    assert_eq!(
        r.source_version,
        inkluse_fixtures::signal_folder::APP_VERSION
    );
    assert_eq!(r.snapshot, two.snapshot);
    assert!(r.snapshot_complete);
    assert_eq!(r.messages_new, CHANGES.new as u64);
    assert_eq!(r.media_written, 1);
    assert_eq!(
        r.media_not_on_phone,
        two.attachments
            .iter()
            .filter(|a| a.local_key.is_none())
            .count() as u64
    );

    // A third run finds nothing new: open and a closing checkpoint only.
    let third = w.run(IMPORT);
    assert_eq!(third.result, RunResult::Ok);
    let after_three = w.archive();
    assert_eq!(after_three.observations.len(), after_two.observations.len());
    assert_eq!(after_three.reports.len(), after_two.reports.len());
    let last = after_three.checkpoints.last().unwrap();
    assert_eq!(last.len(), 2, "{last:?}");
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn an_incomplete_snapshot_imports_its_text_and_its_media_once_signal_is_done() {
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::IosWriting);
    let first = w.run(IMPORT);
    assert_eq!(
        (first.result, first.reason),
        (RunResult::OkMediaWaiting, Some(Reason::SignalStillWriting))
    );
    assert!(first.report.media_waiting_for_signal > 0);
    let a = w.archive();
    assert!(a.media.is_empty());
    let text = a.observations.len();
    let status = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert!(status.waiting.media_bytes_for_signal > 0);

    let one = w.night(1, &CHANGES, Shape::Complete);
    let second = w.run(IMPORT);
    assert_eq!(second.result, RunResult::Ok, "{second:?}");
    let b = w.archive();
    assert_eq!(b.observations.len(), text, "the text is not written again");
    assert_eq!(
        b.media.len(),
        one.attachments
            .iter()
            .filter(|a| a.local_key.is_some())
            .count()
    );
    assert_eq!(
        w.importer
            .status(inkluse_client::now_ms())
            .unwrap()
            .waiting
            .media_bytes,
        0
    );
}

/// What an archive holds, independent of the device that wrote it.
fn content(
    a: &Archive,
) -> (
    std::collections::BTreeSet<[u8; 64]>,
    std::collections::BTreeSet<Vec<u8>>,
) {
    (a.identities(), a.media_hashes())
}

/// The archive one uninterrupted run makes of night 1.
fn reference() -> (
    std::collections::BTreeSet<[u8; 64]>,
    std::collections::BTreeSet<Vec<u8>>,
) {
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    content(&w.archive())
}

/// Observations of BackupInfo differ by nothing but the device that wrote
/// them, so archives are compared by content.
#[test]
fn a_run_cancelled_at_any_phase_is_continued_by_the_next_to_the_same_archive() {
    let want = reference();
    let phases = [
        Phase::Resume,
        Phase::Learn,
        Phase::Pick,
        Phase::Authenticate,
        Phase::Scan,
        Phase::Text,
        Phase::Media,
        Phase::Close,
    ];
    std::thread::scope(|scope| {
        for phase in phases {
            let want = &want;
            scope.spawn(move || {
                let w = World::new(Vault::Folder);
                w.night(1, &CHANGES, Shape::Complete);
                let cancel_at = OnPhase {
                    phase,
                    f: || w.importer.cancel(),
                };
                let cut = w.run_with(&cancel_at, IMPORT);
                assert_eq!(
                    (cut.result, cut.reason),
                    (RunResult::Unfinished, Some(Reason::Cancelled)),
                    "cancelled at {phase:?}"
                );
                let left = w.archive();
                assert!(left.findings_clean(), "{phase:?}");
                let next = w.run(IMPORT);
                assert_eq!(next.result, RunResult::Ok, "after {phase:?}: {next:?}");
                let a = w.archive();
                assert!(a.findings_clean(), "{phase:?}");
                assert_eq!(content(&a), *want, "after a cancel at {phase:?}");
                // A cancelled run closes with a mark; when it left entries
                // standing unsealed, the next run's first checkpoint seals
                // them.
                let epochs = &a.checkpoints;
                if let Some(cancelled) = epochs.iter().rev().nth(1) {
                    assert_eq!(cancelled.last(), Some(&Kind::Mark), "{phase:?}");
                    let entries = cancelled.contains(&Kind::Entry);
                    if entries {
                        assert_eq!(
                            first_checkpoint(epochs.last().unwrap()),
                            Some(Kind::Seal),
                            "{phase:?}: {epochs:?}"
                        );
                    }
                }
                assert!(
                    epochs.last().unwrap().contains(&Kind::Seal),
                    "the run that finished leaves nothing unsealed: {epochs:?}"
                );
            });
        }
    });
}

/// Ends the process the run is in, as far as the run can tell: a panic once
/// `phase` reports `done` steps, caught by the test.
struct EndAt {
    phase: Phase,
    done: u64,
}

impl inkluse_import::Listener for EndAt {
    fn progress(&self, p: inkluse_import::Progress) {
        if p.phase == self.phase && p.done >= self.done {
            panic!("the process ends at {:?}", self.phase);
        }
    }
}

#[test]
fn a_run_whose_process_ends_at_any_phase_is_said_as_stopped_and_continued_to_the_same_archive() {
    let want = reference();
    let ends = [
        (Phase::Resume, 0),
        (Phase::Learn, 0),
        (Phase::Pick, 0),
        (Phase::Authenticate, 0),
        (Phase::Scan, 0),
        (Phase::Text, 0),
        (Phase::Media, 0),
        (Phase::Media, 2),
        (Phase::Close, 0),
    ];
    std::thread::scope(|scope| {
        for (phase, done) in ends {
            let want = &want;
            scope.spawn(move || {
                let mut w = World::with(
                    Vault::Folder,
                    Profile::standard(),
                    &[("keep_progress_seconds", 0.into())],
                );
                let one = w.night(1, &CHANGES, Shape::Complete);
                let end = EndAt { phase, done };
                let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    w.run_with(&end, IMPORT)
                }));
                assert!(ended.is_err(), "{phase:?} {done}");

                // The app is opened again.
                w.restart();
                let s = w.importer.status(inkluse_client::now_ms()).unwrap();
                assert_eq!(
                    (s.last_result, s.reason, s.notify.needs_you),
                    (Some(RunResult::Unfinished), Some(Reason::Cancelled), None),
                    "ended at {phase:?} {done}"
                );
                assert!(s.notify.not_running_at_ms.is_some(), "{phase:?} {done}");
                if phase == Phase::Media {
                    // The text is through; the media still to go waits.
                    let on_phone: u64 = one
                        .attachments
                        .iter()
                        .filter(|a| a.local_key.is_some())
                        .map(|a| a.size)
                        .sum();
                    assert_eq!(s.waiting.messages, 0);
                    assert!(
                        s.waiting.media_bytes > 0
                            && s.waiting.media_bytes <= on_phone
                            && (done == 0 || s.waiting.media_bytes < on_phone),
                        "{:?} of {on_phone}",
                        s.waiting
                    );
                    assert!(s.source_clock_ms.is_some());
                }

                let next = w.run(IMPORT);
                assert_eq!(
                    next.result,
                    RunResult::Ok,
                    "after {phase:?} {done}: {next:?}"
                );
                let a = w.archive();
                assert!(a.findings_clean(), "{phase:?} {done}");
                assert_eq!(content(&a), *want, "after an end at {phase:?} {done}");
                let s = w.importer.status(inkluse_client::now_ms()).unwrap();
                assert_eq!((s.last_result, s.reason), (Some(RunResult::Ok), None));
                assert_eq!(s.waiting, inkluse_import::Waiting::default());
            });
        }
    });
}

#[test]
fn a_connection_or_process_dropped_at_any_write_ends_in_the_same_archive() {
    let want = reference();
    let mut cases = Vec::new();
    for how in [Cut::Before, Cut::After] {
        for fail_at in [1, 2, 3, 5, 8] {
            cases.push((how, fail_at));
        }
    }
    std::thread::scope(|scope| {
        for (how, fail_at) in cases {
            let want = &want;
            scope.spawn(move || {
                let mut w = World::new(Vault::Folder);
                w.night(1, &CHANGES, Shape::Complete);
                let vault = w.tmp.path().join("vault");
                let flaky = move |_: inkluse_import::StoreRequest<'_>| -> inkluse_client::Result<
                    Box<dyn inkluse_client::store::Store>,
                > {
                    Ok(Box::new(Flaky {
                        inner: inkluse_client::store::folder::FolderStore::open(
                            &vault,
                            inkluse_client::store::folder::FolderMode::Vault,
                        )?,
                        fail_at,
                        how,
                        calls: Default::default(),
                    }))
                };
                let cut = w.run_through(&flaky, &(), IMPORT);
                assert_ne!(
                    cut.result,
                    RunResult::Ok,
                    "{how:?} {fail_at}: never reached"
                );
                w.restart();
                let mut runs = 0;
                loop {
                    runs += 1;
                    let next = w.run(IMPORT);
                    if next.result == RunResult::Ok {
                        break;
                    }
                    assert!(runs < 3, "{how:?} at {fail_at}: {next:?}");
                }
                let a = w.archive();
                assert!(a.findings_clean(), "{how:?} {fail_at}");
                assert_eq!(content(&a), *want, "{how:?} at write {fail_at}");
            });
        }
    });
}

#[test]
fn a_vault_over_its_request_rate_is_waited_for() {
    // The vault answers 429 with a Retry-After when a sign-in makes requests
    // faster than it allows; the run waits that long and goes on.
    let w = World::new(Vault::Mock);
    w.night(1, &CHANGES, Shape::Complete);
    w.mock.as_ref().unwrap().rate_limit(3, 1);
    let out = w.run(IMPORT);
    assert_eq!(out.result, RunResult::Ok, "{:?}", (out.result, out.reason));
}

/// A budget mode with `budget`.
fn with_budget(budget: Duration) -> Mode {
    Mode::Import(ImportOptions {
        budget: Some(budget),
        ..match IMPORT {
            Mode::Import(o) => o,
            Mode::Check => unreachable!(),
        }
    })
}

/// Of a run that read a snapshot's frames: how far into its passes it
/// began, counting the scan's frames and then the text pass's.
fn began_at(starts: &Starts, frames: u64) -> Option<u64> {
    starts.of(Phase::Authenticate)?;
    // A scan that went through earlier starts at its end.
    match starts.of(Phase::Scan)? {
        s if s < frames => Some(s),
        _ => Some(frames + starts.of(Phase::Text)?),
    }
}

#[test]
fn a_history_whose_passes_do_not_fit_a_budget_gets_through_over_runs() {
    let profile = Profile {
        chats: 12,
        messages: 1500,
        media_every: 100,
        media_max: 60_000,
        ..Profile::standard()
    };
    // The budget counts the run's checks (one per frame of a pass, per
    // snapshot, file and chunk), never seconds, so it means the same on any
    // machine. A continued run reads the numbering pass and steps through
    // the frames before where it stopped, each a check: five sixths of the
    // three passes of an uninterrupted run leave every run room to get
    // further than the last.
    let ticks = Ticks::default();
    let other = World::with(Vault::Folder, profile.clone(), &[]).clocked(&[], ticks.clock());
    let night = other.night(1, &CHANGES, Shape::Complete);
    let timed = Ticked::new(&ticks);
    // A run reads its clock only while it has a budget: one it cannot spend.
    let unbounded = with_budget(Duration::from_secs(365 * 86_400));
    assert_eq!(other.run_with(&timed, unbounded).result, RunResult::Ok);
    let passes = timed.between(Phase::Authenticate, Phase::Media);
    let want = content(&other.archive());

    let reserve = 1;
    let w = World::with(Vault::Folder, profile, &[]).clocked(
        &[("seal_reserve_seconds", reserve.into())],
        Ticks::default().clock(),
    );
    w.night(1, &CHANGES, Shape::Complete);
    let budget = with_budget(Duration::from_secs(reserve) + Duration::from_millis(passes * 5 / 6));
    let frames = night.frames as u64;
    let (mut runs, mut left) = (Vec::new(), Vec::new());
    loop {
        let starts = Starts::default();
        let out = w.run_with(&starts, budget);
        runs.push((out.result, out.reason));
        if let Some(at) = began_at(&starts, frames) {
            left.push(2 * frames - at);
        }
        let a = w.archive();
        assert!(a.findings_clean(), "after run {}", runs.len());
        assert!(
            a.checkpoints
                .iter()
                .all(|e| e.last().is_some_and(|k| k.is_checkpoint())),
            "every epoch is closed: {:?}",
            a.checkpoints
        );
        if out.result == RunResult::Ok {
            break;
        }
        assert_eq!(out.reason, Some(Reason::BudgetSpent), "{out:?}");
        assert!(runs.len() < 20, "no convergence: {runs:?}, left {left:?}");
    }
    eprintln!("passes {passes} checks; frames left to walk at each run's start: {left:?}");
    // The passes did not fit one budget; each run began where the last one
    // stopped, so what is left to read falls run by run.
    assert!(left.len() >= 2, "the passes fit one budget: {left:?}");
    assert_eq!(left[0], 2 * frames);
    assert!(left.windows(2).all(|p| p[1] < p[0]), "{left:?}");
    // No run on its budget leaves an entry unsealed.
    let a = w.archive();
    for e in &a.checkpoints {
        if e.contains(&Kind::Entry) {
            assert_eq!(e.last(), Some(&Kind::Seal), "{:?}", a.checkpoints);
        }
    }
    assert_eq!(content(&a), want, "after {runs:?}");
}

/// A run cancelled once `phase` reached `done` frames.
fn cut_at(w: &World, phase: Phase, done: u64) -> (RunOutcome, Starts) {
    let starts = Starts::default();
    let out = w.run_with(
        &CancelAt {
            phase,
            done,
            f: || w.importer.cancel(),
            starts: &starts,
        },
        IMPORT,
    );
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Unfinished, Some(Reason::Cancelled)),
        "cut in {phase:?}"
    );
    assert!(w.archive().findings_clean());
    (out, starts)
}

fn long_history() -> Profile {
    Profile {
        chats: 8,
        messages: 2500,
        media_every: 250,
        ..Profile::standard()
    }
}

#[test]
fn a_run_continues_the_scan_and_the_text_pass_where_the_last_one_stopped() {
    let w = World::with(Vault::Folder, long_history(), &[]);
    w.night(1, &CHANGES, Shape::Complete);
    let reference = World::with(Vault::Folder, long_history(), &[]);
    reference.night(1, &CHANGES, Shape::Complete);
    assert_eq!(reference.run(IMPORT).result, RunResult::Ok);

    cut_at(&w, Phase::Scan, 1000);
    let (_, second) = cut_at(&w, Phase::Text, 1000);
    assert_eq!(second.of(Phase::Scan), Some(1000), "the scan continues");
    assert_eq!(second.of(Phase::Text), Some(0));

    let starts = Starts::default();
    let last = w.run_with(&starts, IMPORT);
    assert_eq!(last.result, RunResult::Ok, "{last:?}");
    assert_eq!(
        starts.of(Phase::Text),
        Some(1000),
        "the text pass continues"
    );
    let a = w.archive();
    assert!(a.findings_clean());
    assert_eq!(content(&a), content(&reference.archive()));
    // Nothing written twice: as many observations as the reference's.
    assert_eq!(a.observations.len(), reference.archive().observations.len());
}

#[test]
fn a_snapshot_whose_main_changed_starts_its_passes_again() {
    let w = World::with(Vault::Folder, long_history(), &[]);
    let one = w.night(1, &CHANGES, Shape::Complete);
    cut_at(&w, Phase::Text, 1000);
    let state = w.tmp.path().join("state");
    assert!(state.join("passes.json").exists());

    // The same tag over other bytes: the run's first pass refuses the file
    // before anything remembered of it is used.
    let main = w.main_path(&one.snapshot);
    let original = std::fs::read(&main).unwrap();
    let mut forged = original.clone();
    let at = forged.len() / 2;
    forged[at] ^= 1;
    std::fs::write(&main, &forged).unwrap();
    let out = w.run(IMPORT);
    // Garbled bytes fail as a frame that does not read or as a file that
    // changed, depending on where they are; either way before any use.
    assert_eq!(out.result, RunResult::Failed, "{out:?}");
    assert!(
        matches!(
            out.reason,
            Some(Reason::SourceChanged | Reason::UnreadableBackup)
        ),
        "{out:?}"
    );
    assert_eq!(
        (out.report.observations_written, out.report.media_uploaded),
        (0, 0),
        "nothing of it written"
    );
    assert!(!state.join("passes.json").exists(), "nothing of it kept");

    // The file as it was: its passes start again.
    std::fs::write(&main, &original).unwrap();
    let (_, starts) = cut_at(&w, Phase::Text, 1000);
    assert_eq!(starts.of(Phase::Scan), Some(0));
    assert_eq!(starts.of(Phase::Text), Some(0));

    // A new snapshot, another tag: its passes start from its first frame.
    w.night(2, &CHANGES, Shape::Complete);
    let starts = Starts::default();
    let out = w.run_with(&starts, IMPORT);
    assert_eq!(out.result, RunResult::Ok, "{out:?}");
    assert_eq!(
        (starts.of(Phase::Scan), starts.of(Phase::Text)),
        (Some(0), Some(0))
    );
    let a = w.archive();
    assert!(a.findings_clean());
    let only_two = World::with(Vault::Folder, long_history(), &[]);
    only_two.night(1, &CHANGES, Shape::Complete);
    only_two.night(2, &CHANGES, Shape::Complete);
    assert_eq!(only_two.run(IMPORT).result, RunResult::Ok);
    assert!(a.identities().is_superset(&only_two.archive().identities()));
}

#[test]
fn cancel_returns_at_once_from_a_vault_that_stalls_mid_chunk() {
    let w = World::new(Vault::Mock);
    w.night(1, &CHANGES, Shape::Complete);
    let v = w.mock.as_ref().unwrap();
    v.set_faults(inkluse_client::mock::Faults {
        stall_chunks: true,
        ..Default::default()
    });
    let with_budget = Mode::Import(ImportOptions {
        budget: Some(std::time::Duration::from_secs(3600)),
        metered_ok: true,
        ..Default::default()
    });
    let configured = std::time::Duration::from_secs(
        inkluse_import::Config::parse(&settings(&[]))
            .unwrap()
            .budget_connect_seconds,
    );
    std::thread::scope(|scope| {
        let run = scope.spawn(|| w.run(with_budget));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
        while v.stalled().is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!v.stalled().is_empty(), "a chunk reached the vault");
        let at = std::time::Instant::now();
        w.importer.cancel();
        let out = run.join().unwrap();
        assert!(
            at.elapsed() < configured,
            "returned after {:?}",
            at.elapsed()
        );
        assert_eq!(
            (out.result, out.reason),
            (RunResult::Unfinished, Some(Reason::Cancelled))
        );
    });
    v.set_faults(Default::default());
    let next = w.run(IMPORT);
    assert_eq!(next.result, RunResult::Ok, "{next:?}");
    let a = w.archive();
    let last = a.checkpoints.last().unwrap();
    assert_eq!(
        first_checkpoint(last),
        Some(Kind::Seal),
        "{:?}",
        a.checkpoints
    );
}

#[test]
fn a_cancel_before_a_run_starts_ends_that_run_and_no_later_one() {
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    w.importer.cancel();
    let out = w.run(IMPORT);
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Unfinished, Some(Reason::Cancelled))
    );
    assert!(w.archive().observations.is_empty());
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
}

#[test]
fn the_index_and_a_full_local_copy_decide_alike() {
    let index = World::new(Vault::Folder);
    let full = World::new(Vault::Folder);
    let mut copy = {
        let rk = inkluse_client::read_key::ReadKey::from_text(&full.read_key).unwrap();
        inkluse_replica::Replica::open_full(&full.tmp.path().join("copy.db"), &rk.keys).unwrap()
    };
    for night in [1, 2] {
        index.night(night, &CHANGES, Shape::Complete);
        full.night(night, &CHANGES, Shape::Complete);
        let a = index.run(IMPORT);
        let (rk, ds, sk) = full.keys();
        let b = full
            .importer
            .run_on(
                &mut copy,
                &inkluse_import::Keys {
                    read_key: &rk,
                    device_secret: &ds,
                    signal_backup_key: &sk,
                },
                inkluse_signal_backup::PathSource::new(full.phone()),
                &*full.open_store(),
                &(),
                IMPORT,
            )
            .unwrap();
        assert_eq!(
            (a.result, &a.report),
            (b.result, &b.report),
            "night {night}"
        );
        assert_eq!(
            content(&index.archive()),
            content(&full.archive()),
            "night {night}"
        );
    }
}

#[test]
fn a_second_night_learns_its_own_writes_without_downloading_them() {
    let w = World::new(Vault::Mock);
    let own = Some(w.device_id());
    let log = Listings::default();
    for night in [1, 2] {
        w.night(night, &CHANGES, Shape::Complete);
        let out = w.run_through(&*w.logged_store(&log), &(), IMPORT);
        assert_eq!(out.result, RunResult::Ok, "night {night}: {out:?}");
        let listings = log.take();
        assert!(!listings.is_empty());
        assert!(
            listings.iter().all(|l| *l == own),
            "night {night}: every listing leaves this device out: {listings:?}"
        );
    }
    let a = w.archive();
    assert!(a.findings_clean());
    // The index knows what the device wrote: a third run writes nothing.
    let third = w.run_through(&*w.logged_store(&log), &(), IMPORT);
    assert_eq!(third.result, RunResult::Ok);
    assert_eq!(w.archive().observations.len(), a.observations.len());
    assert_eq!(w.archive().checkpoints.last().unwrap().len(), 2);
}

#[test]
fn an_index_write_lost_after_a_stored_batch_is_made_good_by_the_next_run() {
    let want = reference();
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    // From the close on, another connection holds the index's write lock:
    // the closing batch reaches the vault, the index learns nothing of it.
    let index = w.tmp.path().join("state/index.db");
    let lock = std::sync::Mutex::new(None);
    let at_close = OnPhase {
        phase: Phase::Close,
        f: || {
            let c = rusqlite::Connection::open(&index).unwrap();
            c.execute_batch("BEGIN EXCLUSIVE").unwrap();
            *lock.lock().unwrap() = Some(c);
        },
    };
    let lost = w.try_run(&*w.open_store(), &at_close, IMPORT);
    assert!(
        matches!(lost, Err(inkluse_import::Error::Storage(_))),
        "{lost:?}"
    );
    drop(lock.lock().unwrap().take());
    let vault_has = w.archive();
    assert_eq!(content(&vault_has), want, "the vault holds the whole run");

    let log = Listings::default();
    let next = w.run_through(&*w.logged_store(&log), &(), IMPORT);
    assert_eq!(next.result, RunResult::Ok, "{next:?}");
    assert!(log.take().iter().all(|l| *l == Some(w.device_id())));
    let a = w.archive();
    assert!(a.findings_clean());
    assert_eq!(content(&a), want);
    assert_eq!(
        a.observations.len(),
        vault_has.observations.len(),
        "nothing written again"
    );
}

#[test]
fn an_index_that_lost_this_devices_records_reads_them_back_from_the_vault() {
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let before = w.archive();
    for f in ["index.db", "index.db-wal", "index.db-shm"] {
        let _ = std::fs::remove_file(w.tmp.path().join("state").join(f));
    }
    let log = Listings::default();
    let next = w.run_through(&*w.logged_store(&log), &(), IMPORT);
    assert_eq!(next.result, RunResult::Ok, "{next:?}");
    assert!(log.take().contains(&None), "it read the whole archive");
    let a = w.archive();
    assert!(a.findings_clean());
    assert_eq!(a.observations.len(), before.observations.len());
    assert_eq!(a.media.len(), before.media.len());
}

#[test]
fn a_vault_whose_head_is_not_what_it_acknowledged_is_read_back() {
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let log = Listings::default();
    w.night(2, &CHANGES, Shape::Complete);
    let out = w.run_through(&*w.forgetful_store(&log), &(), IMPORT);
    assert_eq!(out.result, RunResult::Ok, "{out:?}");
    assert!(log.take().contains(&None), "it read the stream back");
    assert!(w.archive().findings_clean());
}

#[test]
fn a_message_whose_file_signal_downloads_later_counts_as_changed_once() {
    let profile = Profile {
        late_download: LateDownload::NeverDownloaded,
        ..Profile::standard()
    };
    let w = World::with(Vault::Folder, profile, &[]);
    let one = w.night(1, &CHANGES, Shape::Complete);
    let first = w.run(IMPORT);
    assert_eq!(first.result, RunResult::Ok);
    let offloaded = one
        .attachments
        .iter()
        .filter(|a| a.local_key.is_none())
        .count() as u64;
    // The file Signal never downloaded is counted with the offloaded ones.
    assert_eq!(first.report.media_not_on_phone, offloaded);
    let after_one = w.archive();

    let two = w.night(2, &CHANGES, Shape::Complete);
    let second = w.run(IMPORT);
    assert_eq!(second.result, RunResult::Ok, "{second:?}");
    assert_eq!(second.report.messages_changed, CHANGES.changed as u64 + 1);
    assert_eq!(second.report.media_uploaded, 1);
    let late = two.late_download.unwrap();
    let hash = two
        .attachments
        .iter()
        .find(|a| a.message == late)
        .unwrap()
        .plaintext_hash;
    let a = w.archive();
    let (m1, _) = after_one.counts();
    let (m2, _) = a.counts();
    assert_eq!(m2 - m1, CHANGES.new + CHANGES.changed + 1);
    assert_eq!(a.media[after_one.media.len()..], [hash.to_vec()]);
    let naming: Vec<_> = a.observations[after_one.observations.len()..]
        .iter()
        .filter(|(_, message, raw)| *message && contains(raw, &hash))
        .collect();
    assert_eq!(naming.len(), 1, "one new observation names the file");
    // Once: the third night's run finds nothing.
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    assert_eq!(w.archive().observations.len(), a.observations.len());
}

#[test]
fn a_run_starts_its_first_phase_at_once() {
    let w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    for run in ["second", "third"] {
        let timed = Timed::default();
        let called = std::time::Instant::now();
        assert_eq!(w.run_with(&timed, IMPORT).result, RunResult::Ok);
        let start_up = timed.at(Phase::Resume).unwrap() - called;
        eprintln!("{run} run: {start_up:?} before its first phase");
        assert!(start_up < Duration::from_secs(1), "{run} run: {start_up:?}");
    }
}

#[test]
fn a_file_the_vault_refuses_does_not_hold_up_the_others() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    let on_phone = one
        .attachments
        .iter()
        .filter(|a| a.local_key.is_some())
        .count();
    assert!(on_phone >= 2);
    // The newest file's first chunk is over the vault's size limit.
    let out = w.run_through(&*flaky(&w, 1, Cut::RefusedChunk), &(), IMPORT);
    assert_eq!(
        (out.result, out.reason),
        (RunResult::OkMediaWaiting, Some(Reason::VaultRefused)),
        "{out:?}"
    );
    assert_eq!(out.report.media_refused, 1);
    assert_eq!(out.report.media_uploaded as usize, on_phone - 1);
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.notify.needs_you, Some(Reason::VaultRefused));

    // The next run tries it again.
    let next = w.run(IMPORT);
    assert_eq!(
        (next.result, next.reason),
        (RunResult::Ok, None),
        "{next:?}"
    );
    assert_eq!(next.report.media_uploaded, 1);
    assert_eq!(w.archive().media.len(), on_phone);
}

#[test]
fn a_redaction_keeps_a_changed_message_out() {
    use inkluse_core::proto;
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let a = w.archive();
    let (chat, author, sent, _) = a.messages[a.messages.len() / 2].clone();

    // The owner redacted the message; the index learns it from the vault.
    let mut index = inkluse_replica::Replica::open_index(&w.importer.index_path()).unwrap();
    index
        .apply(
            &[inkluse_replica::Update::Redaction {
                statement: proto::Redaction::default(),
                note: Some(proto::RedactionNote {
                    messages: vec![proto::MessageIdentity {
                        chat: Some(chat),
                        author: Some(author),
                        sent_time_ms: sent as i64,
                    }],
                    ..Default::default()
                }),
            }],
            &[],
        )
        .unwrap();
    drop(index);

    // The next night the message is still in Signal, edited since.
    let edits = std::cell::Cell::new(0);
    let mut edited = on_items(|i| {
        if i.date_sent == sent
            && let Some(inkluse_model::signal::chat_item::Item::StandardMessage(m)) = &mut i.item
        {
            m.text = Some(inkluse_model::signal::Text {
                body: "edited after the redaction".into(),
                ..Default::default()
            });
            edits.set(edits.get() + 1);
        }
    });
    plant(
        &w,
        &one,
        one.backup_time_ms + inkluse_fixtures::signal_folder::DAY_MS,
        &mut edited,
    );
    drop(edited);
    assert_eq!(edits.get(), 1, "one message edited");
    let next = w.run(IMPORT);
    assert_eq!(next.result, RunResult::Ok, "{next:?}");
    assert_eq!(next.report.messages_changed, 0);
    let after = w.archive();
    assert_eq!(
        after.messages.len(),
        a.messages.len(),
        "nothing of it again"
    );
    assert!(
        after
            .reports
            .last()
            .unwrap()
            .skipped
            .iter()
            .any(|s| s.reason.contains("redaction"))
    );
}

#[test]
fn a_snapshot_signal_prunes_during_the_media_phase_is_source_changed() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    let root = w.phone().join("SignalBackups");
    let away = w.tmp.path().join("pruned");
    std::fs::create_dir(&away).unwrap();
    let prune = OnPhase {
        phase: Phase::Media,
        f: || {
            std::fs::rename(root.join(&one.snapshot), away.join("snapshot")).unwrap();
            std::fs::rename(root.join("files"), away.join("files")).unwrap();
        },
    };
    let out = w.run_with(&prune, IMPORT);
    assert_eq!(
        (out.result, out.reason),
        (RunResult::Failed, Some(Reason::SourceChanged)),
        "{out:?}"
    );
}

/// The phone's folder, except that listing snapshot `gone` fails as for a
/// folder Signal removed after the parent was listed.
struct Pruning {
    inner: inkluse_signal_backup::PathSource,
    gone: String,
}

impl inkluse_signal_backup::Source for Pruning {
    fn list(&self, dir: &str) -> std::io::Result<Vec<inkluse_signal_backup::Entry>> {
        if dir.ends_with(&self.gone) {
            return Err(std::io::ErrorKind::NotFound.into());
        }
        self.inner.list(dir)
    }

    fn open(&self, path: &str) -> std::io::Result<Box<dyn inkluse_signal_backup::SourceFile>> {
        self.inner.open(path)
    }
}

#[test]
fn a_snapshot_folder_removed_while_the_folder_is_listed_is_passed_over() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let two = w.night(2, &CHANGES, Shape::Complete);
    let (rk, ds, sk) = w.keys();
    let out = w
        .importer
        .run(
            &inkluse_import::Keys {
                read_key: &rk,
                device_secret: &ds,
                signal_backup_key: &sk,
            },
            Pruning {
                inner: inkluse_signal_backup::PathSource::new(w.phone()),
                gone: one.snapshot.clone(),
            },
            &*w.open_store(),
            &(),
            IMPORT,
        )
        .unwrap();
    assert_eq!(out.result, RunResult::Ok, "{out:?}");
    assert_eq!(
        out.report.snapshot_written_at_ms,
        Some(two.backup_time_ms as i64)
    );
}

#[test]
fn a_damaged_device_secret_with_an_epoch_left_open_is_an_invalid_key() {
    let mut w = World::new(Vault::Folder);
    w.night(1, &CHANGES, Shape::Complete);
    // The process dies in the media phase: the text's entries are in the
    // outbox, their epoch open.
    let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        w.run_with(
            &OnPhase {
                phase: Phase::Media,
                f: || panic!("the process dies"),
            },
            IMPORT,
        )
    }));
    assert!(died.is_err());
    w.restart();

    let (rk, mut ds, sk) = w.keys();
    ds[32] ^= 1;
    let out = w.importer.run(
        &inkluse_import::Keys {
            read_key: &rk,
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
}

#[test]
fn runs_whose_budget_gets_them_nowhere_ask_for_the_app() {
    let reserve = 1;
    let w = World::new(Vault::Folder).clocked(
        &[("seal_reserve_seconds", reserve.into())],
        Ticks::default().clock(),
    );
    w.night(1, &CHANGES, Shape::Complete);
    // A budget of a few checks: no run gets as far as a frame.
    let tiny = with_budget(Duration::from_secs(reserve) + Duration::from_millis(3));
    let stalls = inkluse_import::Config::parse(&settings(&[]))
        .unwrap()
        .budget_stalls;
    for run in 1..=stalls {
        let out = w.run(tiny);
        let want = if run < stalls {
            Reason::BudgetSpent
        } else {
            Reason::BudgetTooShort
        };
        assert_eq!(
            (out.result, out.reason),
            (RunResult::Unfinished, Some(want)),
            "run {run}"
        );
    }
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.notify.needs_you, Some(Reason::BudgetTooShort));
    assert_eq!(
        s.notify.source_stale,
        inkluse_import::SourceStale::ImportBehind
    );

    // Opened, the app runs without a budget and goes on from there.
    assert_eq!(w.run(IMPORT).result, RunResult::Ok);
    let s = w.importer.status(inkluse_client::now_ms()).unwrap();
    assert_eq!(s.notify.needs_you, None);
}

#[test]
fn the_file_of_a_redacted_message_is_not_uploaded_again() {
    use inkluse_core::proto;
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    let first = w.run(IMPORT);
    assert_eq!(first.result, RunResult::Ok);
    let a = w.archive();

    // A message with a file on the phone that no other message carries.
    let (file, chat, author, sent) = one
        .attachments
        .iter()
        .filter(|f| f.local_key.is_some())
        .find_map(|f| {
            let mut of = a
                .messages
                .iter()
                .filter(|m| contains(&m.3, &f.plaintext_hash));
            let m = of.next()?;
            of.next()
                .is_none()
                .then(|| (f, m.0.clone(), m.1.clone(), m.2))
        })
        .expect("a message with a file of its own");
    let at = a
        .media
        .iter()
        .position(|h| h[..] == file.plaintext_hash)
        .expect("the file is archived");

    // Its redaction as the index learns it from the vault: the file's blob,
    // and the note naming the message and the file.
    let mut index = inkluse_replica::Replica::open_index(&w.importer.index_path()).unwrap();
    index
        .apply(
            &[inkluse_replica::Update::Redaction {
                statement: proto::Redaction {
                    blob_ids: vec![a.media_blobs[at].clone().into()],
                    ..Default::default()
                },
                note: Some(proto::RedactionNote {
                    messages: vec![proto::MessageIdentity {
                        chat: Some(chat),
                        author: Some(author),
                        sent_time_ms: sent as i64,
                    }],
                    identities: vec![],
                    file_hashes: vec![file.plaintext_hash.to_vec().into()],
                }),
            }],
            &[],
        )
        .unwrap();
    drop(index);

    // The next night Signal's backup still holds the message and its file.
    plant(
        &w,
        &one,
        one.backup_time_ms + inkluse_fixtures::signal_folder::DAY_MS,
        &mut |f| f,
    );
    let next = w.run(IMPORT);
    assert_eq!(next.result, RunResult::Ok, "{next:?}");
    assert_eq!(
        next.report.media_uploaded, 0,
        "the redacted message's file went up again"
    );
    // Nor is it counted as a file of the snapshot.
    let referenced = |r: &inkluse_core::proto::ImportReport| r.media_referenced;
    let reports = w.archive().reports;
    assert_eq!(
        referenced(reports.last().unwrap()),
        referenced(&reports[0]) - 1
    );
}

#[test]
fn a_run_that_continues_an_earlier_ones_passes_counts_only_what_it_wrote() {
    let w = World::new(Vault::Folder);
    let one = w.night(1, &NO_CHANGES, Shape::Complete);
    let first = w.run(IMPORT);
    assert_eq!(first.result, RunResult::Ok);
    assert_eq!(first.report.messages_new, one.messages as u64);

    // The media phase is to be done again: the run takes over the passes
    // the first one left and writes no message.
    let path = w.tmp.path().join("state/import.json");
    let mut st: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    st["media_done"] = serde_json::Value::Null;
    std::fs::write(&path, serde_json::to_vec(&st).unwrap()).unwrap();
    let again = w.run(IMPORT);
    assert_eq!(again.result, RunResult::Ok, "{again:?}");
    assert_eq!(
        (
            again.report.messages_new,
            again.report.messages_changed,
            again.report.observations_written
        ),
        (0, 0, 0)
    );
}
