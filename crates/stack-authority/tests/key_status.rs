//! The key status source: a second opinion on the issuer key, asked on every
//! capability and on every re-check, with the age of its answer limited by the
//! verifier itself.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::{baseline_request, baseline_wire, fixture_key_id, memory_authority, memory_store, T0};
use stack_authority::{
    ActionRequest, Authority, AuthorizedAction, AuthzError, ConfigError, KeyId, KeyStatus,
    KeyStatusSource, ManualClock, MAX_KEY_STATUS_AGE_MS,
};

const HOUR: u64 = 3_600_000;

/// A source whose answer the test sets, and which remembers what it was asked.
#[derive(Debug, Clone)]
struct Fake {
    answer: Arc<Mutex<KeyStatus>>,
    asked: Arc<Mutex<Vec<(String, KeyId)>>>,
}

impl Fake {
    fn saying(answer: KeyStatus) -> Self {
        Self {
            answer: Arc::new(Mutex::new(answer)),
            asked: Arc::new(Mutex::new(Vec::new())),
        }
    }
    fn set(&self, answer: KeyStatus) {
        *self.answer.lock().unwrap() = answer;
    }
    fn times_asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

impl KeyStatusSource for Fake {
    fn status(&self, issuer_id: &str, key_id: &KeyId) -> KeyStatus {
        self.asked
            .lock()
            .unwrap()
            .push((issuer_id.to_owned(), *key_id));
        *self.answer.lock().unwrap()
    }
}

/// The baseline verifier, which trusts `issuer-1`, with `fake` asked and answers
/// of up to one hour accepted.
fn with(fake: &Fake) -> Authority {
    memory_authority()
        .with_key_status(Box::new(fake.clone()), HOUR)
        .unwrap()
}

/// The verifier's clock for these tests: 1 second into the key's window.
const NOW: u64 = T0 + 1_000;

fn try_authorize(
    auth: &Authority,
    wire: &[u8],
    request: &ActionRequest,
) -> Result<AuthorizedAction, AuthzError> {
    auth.authorize(wire, request, &ManualClock::new(NOW), &memory_store())
}

fn authorize(auth: &Authority) -> Result<AuthorizedAction, AuthzError> {
    try_authorize(auth, &baseline_wire(), &baseline_request())
}

#[test]
fn an_allowed_fresh_answer_passes_and_the_source_is_asked_about_this_issuer_and_key() {
    let fake = Fake::saying(KeyStatus::Allowed { as_of_ms: NOW });
    let auth = with(&fake);
    assert!(auth.has_key_status());
    assert!(authorize(&auth).is_ok());
    let asked = fake.asked.lock().unwrap().clone();
    assert_eq!(
        asked,
        vec![("issuer-1".to_owned(), fixture_key_id("issuer-1"))]
    );
}

#[test]
fn a_verifier_built_without_a_source_asks_nobody_and_is_unchanged() {
    let auth = memory_authority();
    assert!(!auth.has_key_status());
    assert!(authorize(&auth).is_ok());
}

#[test]
fn a_key_the_source_revoked_is_refused_though_the_trust_set_still_holds_it() {
    let fake = Fake::saying(KeyStatus::Revoked);
    let auth = with(&fake);
    // The trust set itself is unchanged and still trusts the key.
    auth.with_trust(|t| assert!(t.get(&fixture_key_id("issuer-1")).is_some()))
        .unwrap();
    assert_eq!(authorize(&auth).unwrap_err(), AuthzError::KeyStatusRevoked);
}

#[test]
fn a_key_the_source_does_not_know_is_refused() {
    assert_eq!(
        authorize(&with(&Fake::saying(KeyStatus::Unknown))).unwrap_err(),
        AuthzError::KeyStatusUnknown
    );
}

#[test]
fn a_source_that_cannot_answer_refuses_rather_than_passes() {
    assert_eq!(
        authorize(&with(&Fake::saying(KeyStatus::Unavailable))).unwrap_err(),
        AuthzError::KeyStatusUnavailable
    );
}

#[test]
fn the_verifier_limits_the_age_of_an_allowed_answer_and_refuses_one_from_the_future() {
    let at = |as_of_ms: u64| authorize(&with(&Fake::saying(KeyStatus::Allowed { as_of_ms })));
    assert!(at(NOW).is_ok(), "an answer as of now is fresh");
    assert!(
        at(NOW - HOUR + 1).is_ok(),
        "one millisecond inside the limit"
    );
    assert_eq!(
        at(NOW - HOUR).unwrap_err(),
        AuthzError::KeyStatusStale,
        "the limit itself is stale, like a window's end"
    );
    assert_eq!(at(0).unwrap_err(), AuthzError::KeyStatusStale);
    assert_eq!(
        at(NOW + 1).unwrap_err(),
        AuthzError::KeyStatusFromTheFuture,
        "a source cannot claim a later time"
    );
    assert_eq!(
        at(u64::MAX).unwrap_err(),
        AuthzError::KeyStatusFromTheFuture
    );
}

#[test]
fn the_age_limit_is_one_millisecond_to_one_day() {
    let build = |ms: u64| {
        memory_authority()
            .with_key_status(Box::new(Fake::saying(KeyStatus::Unknown)), ms)
            .map(|_| ())
    };
    assert_eq!(build(0).unwrap_err(), ConfigError::KeyStatusAgeOutOfRange);
    assert_eq!(
        build(MAX_KEY_STATUS_AGE_MS + 1).unwrap_err(),
        ConfigError::KeyStatusAgeOutOfRange
    );
    assert_eq!(
        build(u64::MAX).unwrap_err(),
        ConfigError::KeyStatusAgeOutOfRange
    );
    assert!(build(1).is_ok());
    assert!(build(MAX_KEY_STATUS_AGE_MS).is_ok());
}

#[test]
fn the_source_is_not_asked_about_bytes_a_trusted_issuer_did_not_sign() {
    let fake = Fake::saying(KeyStatus::Allowed { as_of_ms: NOW });
    let auth = with(&fake);
    let mut tampered = baseline_wire();
    let last = tampered.len() - 1;
    tampered[last] ^= 1; // inside the signature
    assert_eq!(
        try_authorize(&auth, &tampered, &baseline_request()).unwrap_err(),
        AuthzError::BadSignature
    );
    assert!(try_authorize(&auth, b"not a capability", &baseline_request()).is_err());
    assert_eq!(
        fake.times_asked(),
        0,
        "nothing was asked for unauthenticated bytes"
    );
}

#[test]
fn a_refusal_by_the_source_uses_up_nothing() {
    let fake = Fake::saying(KeyStatus::Unavailable);
    let auth = with(&fake);
    let store = memory_store();
    let clock = ManualClock::new(NOW);
    assert_eq!(
        auth.authorize(&baseline_wire(), &baseline_request(), &clock, &store)
            .unwrap_err(),
        AuthzError::KeyStatusUnavailable
    );
    fake.set(KeyStatus::Allowed { as_of_ms: NOW });
    assert!(
        auth.authorize(&baseline_wire(), &baseline_request(), &clock, &store)
            .is_ok(),
        "the same capability still has its use: the refusal came before the use was recorded"
    );
}

#[test]
fn recheck_follows_the_source_and_never_passes_a_source_that_cannot_answer() {
    let fake = Fake::saying(KeyStatus::Allowed { as_of_ms: NOW });
    let auth = with(&fake);
    let action = authorize(&auth).unwrap();
    assert_eq!(auth.recheck(&action), Ok(()));

    fake.set(KeyStatus::Revoked);
    assert_eq!(auth.recheck(&action), Err(AuthzError::KeyStatusRevoked));
    fake.set(KeyStatus::Unknown);
    assert_eq!(auth.recheck(&action), Err(AuthzError::KeyStatusUnknown));
    fake.set(KeyStatus::Unavailable);
    assert_eq!(auth.recheck(&action), Err(AuthzError::KeyStatusUnavailable));
}

#[test]
fn recheck_does_not_apply_the_age_limit_to_a_permission_already_given() {
    let fake = Fake::saying(KeyStatus::Allowed { as_of_ms: NOW });
    let auth = with(&fake);
    let action = authorize(&auth).unwrap();
    // The answer is now far too old for a new capability, but the key was not withdrawn.
    fake.set(KeyStatus::Allowed { as_of_ms: 0 });
    assert_eq!(auth.recheck(&action), Ok(()));
    assert_eq!(
        authorize(&auth).unwrap_err(),
        AuthzError::KeyStatusStale,
        "a new capability is still refused"
    );
}

#[test]
fn telling_the_verifier_the_source_changed_advances_the_epoch_and_runs_the_hook() {
    let fake = Fake::saying(KeyStatus::Allowed { as_of_ms: NOW });
    let auth = with(&fake);
    let ran = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&ran);
    assert!(auth.set_change_hook(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
    }));
    assert_eq!(auth.revocation_epoch(), 0);
    auth.key_status_changed();
    assert_eq!(auth.revocation_epoch(), 1);
    assert_eq!(ran.load(Ordering::SeqCst), 1);
}
