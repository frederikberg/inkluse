//! `spec/phone-states.json` against the library: a state for every reason a
//! run can end with, and notification rules that agree with the library's.

use std::collections::BTreeSet;
use std::path::Path;

use inkluse_import::Reason;
use serde_json::Value;

/// Every reason, in declaration order. The match is exhaustive, so a new
/// reason does not compile until it is named here.
fn after(r: Option<Reason>) -> Option<Reason> {
    use Reason::*;
    match r {
        None => Some(NoBackup),
        Some(NoBackup) => Some(SignalStillWriting),
        Some(SignalStillWriting) => Some(MeteredNetwork),
        Some(MeteredNetwork) => Some(Cancelled),
        Some(Cancelled) => Some(BudgetSpent),
        Some(BudgetSpent) => Some(Breaker),
        Some(Breaker) => Some(RotatedElsewhere),
        Some(RotatedElsewhere) => Some(Revoked),
        Some(Revoked) => Some(CannotReadFolder),
        Some(CannotReadFolder) => Some(CannotReadWhileLocked),
        Some(CannotReadWhileLocked) => Some(WrongSignalKey),
        Some(WrongSignalKey) => Some(SignedOut),
        Some(SignedOut) => Some(VaultUnreachable),
        Some(VaultUnreachable) => Some(VaultRefused),
        Some(VaultRefused) => Some(SourceChanged),
        Some(SourceChanged) => Some(UnreadableBackup),
        Some(UnreadableBackup) => Some(FramesLeftOut),
        Some(FramesLeftOut) => Some(BudgetTooShort),
        Some(BudgetTooShort) => Some(StorageFailed),
        Some(StorageFailed) => Some(InvalidKey),
        Some(InvalidKey) => Some(FolderAccessLost),
        Some(FolderAccessLost) => Some(ArchiveFull),
        Some(ArchiveFull) => None,
    }
}

fn reasons() -> Vec<Reason> {
    std::iter::successors(after(None), |r| after(Some(*r))).collect()
}

fn table() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/phone-states.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn name(r: Reason) -> String {
    serde_json::to_value(r)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn every_reason_has_its_state_and_notifies_as_the_library_says() {
    let t = table();
    let states = t["states"].as_object().unwrap();
    let all = reasons();
    assert_eq!(
        all.iter().map(|r| name(*r)).collect::<BTreeSet<_>>().len(),
        all.len(),
        "a reason is named twice"
    );
    for r in &all {
        let s = &states
            .get(&name(*r))
            .unwrap_or_else(|| panic!("no state for {r:?}"));
        assert_eq!(s["from"], "reason", "{r:?}");
        let notify = s["notify"].as_str().unwrap();
        assert_eq!(
            notify == "needs_you",
            r.needs_you(),
            "{r:?}: the table says {notify}, the library needs_you() {}",
            r.needs_you()
        );
    }
    let named: BTreeSet<String> = all.iter().map(|r| name(*r)).collect();
    for (key, s) in states {
        if s["from"] == "reason" {
            assert!(named.contains(key), "{key} is not a reason of the library");
        }
    }
}

#[test]
fn every_state_is_whole() {
    let t = table();
    assert_eq!(t["format"], "inkluse-phone-states-1");
    let buttons = t["buttons"].as_object().unwrap();
    let runs = ["archive_now", "continue_import"];
    for (key, s) in t["states"].as_object().unwrap() {
        assert!(
            ["reason", "status", "app"].contains(&s["from"].as_str().unwrap()),
            "{key}: from"
        );
        let sentence = &s["sentence"];
        assert!(
            sentence.is_null()
                || sentence.is_string()
                || (sentence["ios"].is_string() && sentence["android"].is_string()),
            "{key}: sentence"
        );
        let shown: Vec<&str> = s["buttons"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b.as_str().unwrap())
            .collect();
        for b in &shown {
            assert!(buttons.contains_key(*b), "{key}: no label for {b}");
        }
        if s["on_open"].as_bool().unwrap() {
            assert!(
                shown.iter().any(|b| runs.contains(b)),
                "{key}: runs on open without a run button"
            );
        }
        let notify = s["notify"].as_str().unwrap();
        assert!(
            ["needs_you", "alarm", "app", "none"].contains(&notify),
            "{key}: notify {notify}"
        );
        let n = &s["notification"];
        assert_eq!(
            notify == "none",
            n.is_null(),
            "{key}: a notification exactly when one is due"
        );
        if !n.is_null() {
            assert!(n["title"].is_string() && n["body"].is_string(), "{key}");
        }
        // A state that stops the archive is not a dead end: something to
        // tap, or a sentence that says it goes on by itself.
        if s["from"] != "app" && !sentence.is_null() {
            assert!(!shown.is_empty(), "{key}: a sentence without a button");
        }
    }
}
