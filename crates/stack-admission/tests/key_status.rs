//! The kernel asks a key status source about the issuer key, and will not start
//! without one. With the real pipeline, the real stores and fixture keys.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::*;
use stack_admission::{BuildError, RefusalReason, Stage};
use stack_authority::{
    AuthzError, ConfigError, KeyId, KeyStatus, KeyStatusSource, MAX_KEY_STATUS_AGE_MS,
};

const HOUR: u64 = 3_600_000;

/// Answers what the test says, and counts how often it was asked.
#[derive(Debug, Clone)]
struct Switch {
    answer: Arc<Mutex<KeyStatus>>,
    asked: Arc<AtomicUsize>,
    /// After this many questions the answer becomes `then`, if set.
    flip_after: Arc<Mutex<Option<(usize, KeyStatus)>>>,
}

impl Switch {
    fn saying(answer: KeyStatus) -> Self {
        Self {
            answer: Arc::new(Mutex::new(answer)),
            asked: Arc::new(AtomicUsize::new(0)),
            flip_after: Arc::new(Mutex::new(None)),
        }
    }
    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl KeyStatusSource for Switch {
    fn status(&self, _issuer_id: &str, _key_id: &KeyId) -> KeyStatus {
        let n = self.asked.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some((after, then)) = *self.flip_after.lock().unwrap() {
            if n > after {
                return then;
            }
        }
        *self.answer.lock().unwrap()
    }
}

/// A request the kernel would run, signed by the trusted fixture issuer.
fn honest(h: &Harness) -> serde_json::Value {
    let case = all_pass();
    let spec = CapSpec::for_case(&case, "echo", RESOURCE);
    let _ = h;
    payload_with(&case, &spec.issue(), "echo", RESOURCE)
}

#[test]
fn the_kernel_starts_with_a_source_and_says_so() {
    let dir = TempDir::new("ks-start");
    let h = Builder::new(dir.path()).start();
    assert!(h.admission.authority().has_key_status());
}

#[test]
fn the_kernel_will_not_start_with_an_age_limit_of_zero_or_over_a_day() {
    for ms in [0, MAX_KEY_STATUS_AGE_MS + 1, u64::MAX] {
        let dir = TempDir::new("ks-age");
        let err = Builder::new(dir.path())
            .key_status(Box::new(Switch::saying(KeyStatus::Unknown)), ms)
            .build()
            .err()
            .unwrap_or_else(|| panic!("a limit of {ms} ms must refuse to start"));
        assert_eq!(
            err,
            BuildError::Authority(ConfigError::KeyStatusAgeOutOfRange)
        );
    }
    let dir = TempDir::new("ks-age-ok");
    assert!(Builder::new(dir.path())
        .key_status(
            Box::new(Switch::saying(KeyStatus::Unknown)),
            MAX_KEY_STATUS_AGE_MS
        )
        .build()
        .is_ok());
}

#[test]
fn an_allowed_key_runs_and_the_source_was_asked() {
    let dir = TempDir::new("ks-allowed");
    let sw = Switch::saying(KeyStatus::Allowed { as_of_ms: T0 });
    // as_of is the harness's start time; the kernel clock moves a little after start, well inside an hour.
    let h = Builder::new(dir.path())
        .key_status(Box::new(sw.clone()), HOUR)
        .start();
    let r = h.process(honest(&h));
    assert!(r.is_success(), "{r:?}");
    assert_eq!(h.runs(), 1);
    assert!(
        sw.asked() >= 2,
        "asked at authorization and again right before the worker starts: {}",
        sw.asked()
    );
}

#[test]
fn a_key_the_source_revoked_is_refused_though_the_kernels_trust_set_holds_it() {
    let dir = TempDir::new("ks-revoked");
    let sw = Switch::saying(KeyStatus::Revoked);
    let h = Builder::new(dir.path())
        .key_status(Box::new(sw), HOUR)
        .start();
    // The kernel's own trust set still trusts the fixture issuer's key.
    let id = issuer_public_key(ISSUER).key_id();
    h.admission
        .authority()
        .with_trust(|t| assert!(t.get(&id).is_some()))
        .unwrap();
    let r = h.refusal(honest(&h));
    assert_eq!(r.stage, Stage::Authorization);
    assert_eq!(
        r.reason,
        RefusalReason::Authorization(AuthzError::KeyStatusRevoked)
    );
    h.assert_rejected_recorded(&r);
    assert_eq!(h.runs(), 0, "nothing ran");
}

#[test]
fn a_source_whose_knowledge_is_too_old_refuses_every_capability() {
    let dir = TempDir::new("ks-stale");
    // Knowledge from a day before the kernel's clock, against a one hour limit.
    let sw = Switch::saying(KeyStatus::Allowed {
        as_of_ms: T0 - 24 * HOUR,
    });
    let h = Builder::new(dir.path())
        .key_status(Box::new(sw), HOUR)
        .start();
    let r = h.refusal(honest(&h));
    assert_eq!(
        r.reason,
        RefusalReason::Authorization(AuthzError::KeyStatusStale)
    );
    assert_eq!(h.runs(), 0);
}

#[test]
fn a_source_that_cannot_answer_stops_the_kernel_running_anything() {
    let dir = TempDir::new("ks-unavailable");
    let h = Builder::new(dir.path())
        .key_status(Box::new(Switch::saying(KeyStatus::Unavailable)), HOUR)
        .start();
    let r = h.refusal(honest(&h));
    assert_eq!(
        r.reason,
        RefusalReason::Authorization(AuthzError::KeyStatusUnavailable)
    );
    assert_eq!(h.runs(), 0);
}

#[test]
fn a_key_revoked_after_authorization_but_before_the_worker_starts_never_runs() {
    let dir = TempDir::new("ks-prespawn");
    let sw = Switch::saying(KeyStatus::Allowed { as_of_ms: T0 });
    // Allowed for the first question (authorization), revoked from the second (the re-check before spawn).
    *sw.flip_after.lock().unwrap() = Some((1, KeyStatus::Revoked));
    let h = Builder::new(dir.path())
        .key_status(Box::new(sw.clone()), HOUR)
        .start();
    let r = h.process(honest(&h));
    assert!(!r.is_success(), "{r:?}");
    assert_eq!(h.runs(), 0, "the worker was never started");
    assert!(sw.asked() >= 2);
}
