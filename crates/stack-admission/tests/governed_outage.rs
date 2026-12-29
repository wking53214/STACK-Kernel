//! P3-2 Phase 4 through the whole kernel, with real supervised processes: a stuck governance service delays only the
//! agent it is stuck on, and an agent whose tighter limit could not be saved is held until it is, and keeps that limit
//! over a restart.
//!
//! Every key is a TEST FIXTURE (tests/common/mod.rs).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::Read;
use std::net::TcpListener;
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::governed::*;
use common::*;
use serde_json::json;
use stack_admission::{AdmissionResult, RefusalReason};
use stack_governed_deadline::GovernedDeadlineSource;
use stack_p3_2::governed_limits::{GovernedLimits, HttpSource};

/// How long the kernel waits for the service here. A run that has to wait for another agent's answer takes this long.
const CUTOFF: Duration = Duration::from_secs(8);

#[test]
fn a_service_stuck_on_one_agent_does_not_delay_another_agents_real_run() {
    // Both ways a kernel can hold its worker, see `governed_deadline.rs`.
    for shipped in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (stuck, is_stuck) = channel();
        // Answers "nothing governed" about everyone but agent-7, whose question it takes and never answers.
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for c in listener.incoming() {
                let mut c = c.unwrap();
                let mut buf = [0u8; 2048];
                let n = c.read(&mut buf).unwrap();
                if String::from_utf8_lossy(&buf[..n]).contains("agent-7") {
                    held.push(c);
                    let _ = stuck.send(());
                } else {
                    use std::io::Write;
                    let _ = c.write_all(b"HTTP/1.1 404 Not Found\r\n\r\n{}");
                }
            }
        });
        let dir = TempDir::new("gov-stuck");
        let mut h = Builder::new(dir.path()).policy(approved_policy()).start();
        let limits = GovernedLimits::new(
            HttpSource {
                host: "127.0.0.1".into(),
                port,
                token: None,
                timeout: CUTOFF,
            },
            Duration::ZERO,
        );
        h.admission = h
            .admission
            .with_governed_deadlines(Box::new(GovernedDeadlineSource(limits)), FLOOR)
            .unwrap();
        if shipped {
            h.admission = h.admission.with_supervised_executor(test_executor());
        }
        let first = h.envelope(honest_payload(&named(), "echo"));
        let other = h.envelope(honest_payload(&case_for(Some(json!("agent-8"))), "echo"));
        std::thread::scope(|t| {
            let waiting = t.spawn(|| h.admission.process(&first));
            is_stuck.recv_timeout(CUTOFF).unwrap();
            let start = Instant::now();
            let r = h.admission.process(&other);
            let took = start.elapsed();
            assert!(r.is_success(), "{r:?}");
            println!(
                "observed (shipped path: {shipped}): the other agent's run took {} ms",
                took.as_millis()
            );
            assert!(took < CUTOFF / 2, "it waited for the stuck agent: {took:?}");
            // The stuck one ends at the cutoff, with no limit known: held, not given the maximum.
            let AdmissionResult::Refused(r) = waiting.join().unwrap() else {
                panic!("it was not held")
            };
            assert_eq!(r.reason, RefusalReason::DeadlineUnknown("agent-7".into()));
        });
    }
}

#[test]
fn a_tighter_limit_that_cannot_be_saved_holds_the_run_and_uses_nothing_up() {
    let dir = TempDir::new("gov-unsaved");
    let s = Service::new(dir.path());
    s.says(limit(900 * MS, 2));
    let mut h = Builder::new(dir.path()).policy(approved_policy()).start();
    let watched = Arc::new(*s.reader()); // the operator's handle on what the kernel uses
    h.admission = h
        .admission
        .with_governed_deadlines(Box::new(Arc::clone(&watched)), FLOOR)
        .unwrap();
    assert!(h.process(honest_payload(&named(), "echo")).is_success());
    assert_eq!(watched.0.stats().not_saved_now, 0);

    // The reader writes `saved-limits.tmp` first. A directory of that name makes every save fail.
    let in_the_way = s.saved.with_extension("tmp");
    std::fs::create_dir(&in_the_way).unwrap();
    s.says(limit(400 * MS, 3));
    let payload = honest_payload(&named(), "echo"); // a one-time capability
    let r = h.refusal(payload.clone());
    assert_eq!(r.reason, RefusalReason::DeadlineNotSaved("agent-7".into()));
    assert!(r.reason.to_string().contains("could not be saved to disk"));
    h.assert_rejected_recorded(&r);
    assert_eq!(h.runs(), 1, "nothing started");
    let n = watched.0.stats();
    assert_eq!((n.not_saved_now, n.held_not_saved), (1, 1));
    let log = String::from_utf8_lossy(&h.receipt_bytes()).into_owned();
    assert!(
        log.contains("could not be saved"),
        "the signed log says why"
    );

    std::fs::remove_dir(&in_the_way).unwrap();
    s.goes_down(); // the disk was the problem, so the service is not needed
    assert!(
        h.process(payload).is_success(),
        "the same capability still works"
    );
    let given = |h: &Harness| {
        let a = attempts(h).pop().unwrap();
        a.worker.unwrap().limits.wall_clock_deadline_ns / MS
    };
    assert_eq!(given(&h), 400);

    assert_eq!(watched.0.stats().not_saved_now, 0);

    // A restart with the service still down: the tighter limit is there.
    let now = stack_authority::Clock::now_unix_ms(h.clock.as_ref());
    drop(h);
    let mut h = Builder::restarting(dir.path(), now)
        .policy(approved_policy())
        .start_after_release();
    h.set_next_seq(50);
    h.admission = h
        .admission
        .with_governed_deadlines(s.reader(), FLOOR)
        .unwrap();
    assert!(h.process(honest_payload(&named(), "echo")).is_success());
    assert_eq!(given(&h), 400);
}
