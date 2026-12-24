//! The HTTP store against the mock vault: what it does when the vault asks
//! it to wait, to sign in again, or to say who it is.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use inkluse_client::Error;
use inkluse_client::cancel::Cancel;
use inkluse_client::mock::{Gate, MockVault};
use inkluse_client::store::http::{HttpStore, IoTimeouts, TokenProvider, list_tenants};

const GOOD: &str = "good-token";
/// Any archive will do: the tests ask nothing of its contents.
const ANCHOR: [u8; 64] = [7; 64];

/// A sign-in whose first token is stale and whose refreshed one is
/// `refreshed`.
struct Tokens {
    refreshed: &'static str,
    refreshes: AtomicU32,
    name: Option<&'static str>,
}

impl Tokens {
    fn new(refreshed: &'static str, name: Option<&'static str>) -> Self {
        Tokens {
            refreshed,
            refreshes: AtomicU32::new(0),
            name,
        }
    }
}

impl TokenProvider for Tokens {
    fn token(&self) -> inkluse_client::Result<String> {
        Ok("stale-token".into())
    }

    fn token_refreshed(&self) -> inkluse_client::Result<String> {
        self.refreshes.fetch_add(1, Ordering::SeqCst);
        Ok(self.refreshed.into())
    }

    fn device_name(&self) -> Option<String> {
        self.name.map(str::to_owned)
    }
}

fn vault(dir: &std::path::Path) -> MockVault {
    MockVault::start_empty(dir, &ANCHOR, GOOD, Gate::Unauthorized).unwrap()
}

fn store(v: &MockVault, tokens: impl TokenProvider + 'static) -> HttpStore {
    HttpStore::new(&v.url(), ANCHOR, Box::new(tokens), Duration::from_secs(30))
}

#[test]
fn a_refused_token_is_replaced_once_and_the_request_repeated() {
    let tmp = tempfile::tempdir().unwrap();
    let v = vault(tmp.path());
    let tokens = std::sync::Arc::new(Tokens::new(GOOD, None));
    let s = store(&v, tokens.clone());
    assert!(!s.exists().unwrap(), "the repeated request is answered");
    assert_eq!(tokens.refreshes.load(Ordering::SeqCst), 1);

    // A refreshed token that is refused as well ends the request: one
    // refresh per request, not a loop.
    let tokens = std::sync::Arc::new(Tokens::new("also-stale", None));
    let s = store(&v, tokens.clone());
    assert!(matches!(s.exists(), Err(Error::NotSignedIn(_))));
    assert_eq!(tokens.refreshes.load(Ordering::SeqCst), 1);
}

#[test]
fn the_sign_in_names_its_device_when_it_has_a_name() {
    let tmp = tempfile::tempdir().unwrap();
    let v = vault(tmp.path());
    store(&v, Tokens::new(GOOD, None)).exists().unwrap();
    assert!(v.device_names().is_empty());
    store(&v, Tokens::new(GOOD, Some("Pixel 9")))
        .exists()
        .unwrap();
    assert_eq!(v.device_names(), ["Pixel 9"]);
}

#[test]
fn a_vault_that_says_wait_is_waited_for_and_asked_again() {
    let tmp = tempfile::tempdir().unwrap();
    let v = vault(tmp.path());
    let s = store(&v, Tokens::new(GOOD, None));
    v.rate_limit(1, 1);
    let at = Instant::now();
    assert!(!s.exists().unwrap());
    assert!(
        at.elapsed() >= Duration::from_millis(900),
        "{:?}",
        at.elapsed()
    );

    // The listing of a sign-in's archives is waited for as well.
    v.rate_limit(1, 1);
    let at = Instant::now();
    let list = list_tenants(&v.url(), &Tokens::new(GOOD, None), Duration::from_secs(30));
    assert!(list.unwrap().is_empty());
    assert!(
        at.elapsed() >= Duration::from_millis(900),
        "{:?}",
        at.elapsed()
    );
}

#[test]
fn a_cancel_during_the_wait_returns_within_a_moment() {
    let tmp = tempfile::tempdir().unwrap();
    let v = vault(tmp.path());
    let cancel = Cancel::new();
    let s = store(&v, Tokens::new(GOOD, None)).with_cancel(&cancel);
    v.rate_limit(1, 20);
    std::thread::scope(|scope| {
        let call = scope.spawn(|| s.exists());
        std::thread::sleep(Duration::from_millis(500));
        let at = Instant::now();
        cancel.cancel();
        let r = call.join().unwrap();
        assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
        assert!(at.elapsed() < Duration::from_secs(2), "{:?}", at.elapsed());
    });
}

#[test]
fn a_wait_that_reaches_past_the_end_of_the_run_is_not_made() {
    let tmp = tempfile::tempdir().unwrap();
    let v = vault(tmp.path());
    let s = store(&v, Tokens::new(GOOD, None));
    s.set_io_timeouts(Some(IoTimeouts {
        connect: Duration::from_secs(5),
        send: Duration::from_secs(5),
        receive: Duration::from_secs(5),
        deadline: Some(Instant::now() + Duration::from_secs(3)),
    }));
    v.rate_limit(1, 10);
    let at = Instant::now();
    let r = s.exists();
    assert!(matches!(r, Err(Error::Transport(_))), "{r:?}");
    assert!(at.elapsed() < Duration::from_secs(2), "{:?}", at.elapsed());
}

#[test]
fn a_vault_that_keeps_saying_wait_ends_in_its_refusal() {
    let tmp = tempfile::tempdir().unwrap();
    let v = vault(tmp.path());
    let s = store(&v, Tokens::new(GOOD, None));
    v.rate_limit(1000, 1);
    let r = s.exists();
    assert!(matches!(r, Err(Error::Vault { status: 429, .. })), "{r:?}");
}
