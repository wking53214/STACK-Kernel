//! A one-time capability runs once, also at the moment it expires, when
//! another request with a later clock reading overtakes the replay. With the
//! real pipeline, the real stores, the real worker and fixture keys.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use stack_admission::{AdmissionResult, RefusalReason};
use stack_authority::{AuthzError, KeyId, KeyStatus, KeyStatusSource, ManualClock};

/// Allows every key. The one question asked after it is armed waits until the
/// test lets it go, as a slow status service would make it wait.
#[derive(Debug)]
struct SlowOnce {
    clock: Arc<ManualClock>,
    armed: Mutex<Option<(Sender<()>, Receiver<()>)>>,
}

#[derive(Debug, Clone)]
struct Source(Arc<SlowOnce>);

impl KeyStatusSource for Source {
    fn status(&self, issuer_id: &str, key_id: &KeyId) -> KeyStatus {
        let hold = self.0.armed.lock().unwrap().take();
        let answer = AllowEveryKey(self.0.clock.clone()).status(issuer_id, key_id);
        if let Some((asked, go_on)) = hold {
            asked.send(()).unwrap();
            go_on.recv_timeout(Duration::from_secs(30)).unwrap();
        }
        answer
    }
}

#[test]
fn a_replay_overtaken_by_a_later_request_at_expiry_does_not_run_again() {
    let dir = TempDir::new("one-time-expiry");
    let clock = Arc::new(ManualClock::new(T0));
    let source = Source(Arc::new(SlowOnce {
        clock: clock.clone(),
        armed: Mutex::new(None),
    }));
    let h = Builder::new(dir.path())
        .clock(clock)
        .key_status(Box::new(source.clone()), HOUR)
        .start();
    let case = all_pass();

    let mut spec = CapSpec::for_case(&case, "echo", RESOURCE);
    spec.expires_at_ms = h.now() + 1_000;
    let expires = spec.expires_at_ms;
    let once = spec.issue();
    let first = h.process(payload_with(&case, &once, "echo", RESOURCE));
    assert!(first.is_success(), "{first:?}");

    // The replay reads the clock one millisecond before expiry, then waits.
    h.clock.advance(expires - 1 - h.now());
    let replay = h.envelope(payload_with(&case, &once, "echo", RESOURCE));
    let (asked_tx, asked) = channel();
    let (go_on, go_on_rx) = channel();
    *source.0.armed.lock().unwrap() = Some((asked_tx, go_on_rx));
    let second = std::thread::scope(|s| {
        let waiting = s.spawn(|| h.admission.process(&replay));
        asked.recv_timeout(Duration::from_secs(30)).unwrap();
        // Another capability is used after the expiry, and finishes first.
        h.clock.advance(1);
        let other = h.process(honest_payload(&case, "echo"));
        assert!(other.is_success(), "{other:?}");
        go_on.send(()).unwrap();
        waiting.join().unwrap()
    });

    assert_eq!(h.runs(), 2, "the replay ran: {second:?}");
    let AdmissionResult::Refused(refused) = &second else {
        panic!("the replay is refused: {second:?}");
    };
    assert_eq!(
        refused.reason,
        RefusalReason::Authorization(AuthzError::Expired)
    );
    h.assert_rejected_recorded(refused);
}
