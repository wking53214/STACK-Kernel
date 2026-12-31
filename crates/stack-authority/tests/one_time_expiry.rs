//! One-time use when clock readings reach the store out of order: a request
//! that read the clock before a capability expired can get to the store after
//! one that read it later.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{
    authority_with, baseline_capability, baseline_request, fixture_nonce, issue, production_config,
    TempDir, T0,
};
use stack_authority::{
    AuthorityConfig, AuthzError, CapabilityDigest, FileUseStore, ManualClock, MemoryUseStore,
    UseError, UseKey, UseStore,
};

/// A one-time capability `id`, valid over `[from, until)`.
fn once(id: &str, nonce: &str, from: u64, until: u64) -> Vec<u8> {
    let mut cap = baseline_capability();
    cap.cap_id = id.into();
    cap.one_time = true;
    cap.nonce = fixture_nonce(nonce);
    cap.not_before_ms = from;
    cap.expires_at_ms = until;
    issue(&cap, "issuer-1")
}

/// Any store will do: only the order of the readings is under test.
fn try_at(store: &dyn UseStore, wire: &[u8], now: u64) -> Result<(), AuthzError> {
    authority_with(AuthorityConfig {
        require_durable_use_store: false,
        ..production_config()
    })
    .authorize(wire, &baseline_request(), &ManualClock::new(now), store)
    .map(|_| ())
}

#[test]
fn a_replay_with_an_earlier_reading_is_refused_after_the_use_has_expired() {
    let dir = TempDir::new("expiry-order");
    let file = FileUseStore::open(dir.file("uses.log"), 16).unwrap();
    let memory = MemoryUseStore::new(16);
    let stores: [&dyn UseStore; 2] = [&file, &memory];
    for store in stores {
        let wire = once("cap-once", "n1", T0, T0 + 1_000);
        let other = once("cap-other", "n2", T0, T0 + 9_000);
        assert_eq!(try_at(store, &wire, T0 + 10), Ok(()));
        assert_eq!(try_at(store, &wire, T0 + 999), Err(AuthzError::Replay));
        assert_eq!(try_at(store, &other, T0 + 1_000), Ok(()));
        assert_eq!(try_at(store, &wire, T0 + 999), Err(AuthzError::Expired));
    }
    assert_eq!(file.records(), Some(2), "the refusal wrote nothing");
}

#[test]
fn an_earlier_reading_alone_refuses_nothing_that_has_not_expired() {
    let store = MemoryUseStore::new(16);
    let first = once("cap-1", "n1", T0, T0 + 9_000);
    let second = once("cap-2", "n2", T0, T0 + 9_000);
    assert_eq!(try_at(&store, &first, T0 + 5_000), Ok(()));
    assert_eq!(try_at(&store, &second, T0 + 10), Ok(()));
}

#[test]
fn what_a_refused_call_made_the_store_forget_counts_too() {
    let store = MemoryUseStore::new(1);
    let (a, b) = (
        CapabilityDigest::of_wire(b"a"),
        CapabilityDigest::of_wire(b"b"),
    );
    let key = |cap_id, digest| UseKey { cap_id, digest };
    assert_eq!(store.record_use(&key("a", &a), true, 100, 0), Ok(()));
    assert_eq!(
        store.record_use(&key("b", &b), true, 100, 100),
        Err(UseError::Expired)
    );
    assert_eq!(store.len(), Some(0));
    assert_eq!(
        store.record_use(&key("a", &a), true, 100, 99),
        Err(UseError::Expired)
    );
}

#[test]
fn a_restart_with_an_earlier_clock_still_knows_an_expired_use() {
    let dir = TempDir::new("expiry-restart");
    let path = dir.file("uses.log");
    let wire = once("cap-once", "n1", T0, T0 + 1_000);
    {
        let store = FileUseStore::open(&path, 16).unwrap();
        assert_eq!(try_at(&store, &wire, T0 + 10), Ok(()));
        let other = once("cap-other", "n2", T0, T0 + 9_000);
        assert_eq!(try_at(&store, &other, T0 + 1_000), Ok(()));
        assert_eq!(store.len(), Some(1), "forgotten in memory");
    }
    let store = FileUseStore::open(&path, 16).unwrap();
    assert_eq!(try_at(&store, &wire, T0 + 999), Err(AuthzError::Replay));
}

#[test]
fn a_use_under_an_id_whose_earlier_capability_expired_survives_a_restart() {
    let dir = TempDir::new("expiry-id");
    let path = dir.file("uses.log");
    let early = once("cap-x", "n1", T0, T0 + 1_000);
    let late = once("cap-x", "n2", T0 + 1_500, T0 + 9_000);
    {
        let store = FileUseStore::open(&path, 16).unwrap();
        assert_eq!(try_at(&store, &early, T0 + 10), Ok(()));
        assert_eq!(try_at(&store, &late, T0 + 2_000), Ok(()));
        assert_eq!(try_at(&store, &late, T0 + 2_001), Err(AuthzError::Replay));
    }
    for now in [T0 + 2_002, T0 + 2_003] {
        let store = FileUseStore::open(&path, 16).unwrap();
        assert_eq!(store.len(), Some(1));
        assert_eq!(try_at(&store, &late, now), Err(AuthzError::Replay));
    }
}
