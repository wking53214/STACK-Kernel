//! Format version 4: the record of a governed run says what was approved, what was governed and what was given, and the
//! verifier recomputes the last from the first two. Shorter than approved passes; longer never does.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use stack_receipt::{
    canonical_bytes, decode_record, verify_receipt_chain, Attempted, Check, DecodeError, Event,
    Expectations, FindingCode, GovernedDeadline, Record, Verification, DOMAIN_TAG_V2,
    DOMAIN_TAG_V4,
};

const APPROVED: u64 = 2_000_000_000;

fn facts(governed_ns: Option<u64>) -> GovernedDeadline {
    GovernedDeadline {
        agent_id: "agent-7".into(),
        approved_ns: APPROVED,
        floor_ns: 500_000_000,
        governed_ns,
        governed_version: 3,
        confirmed: true,
    }
}

fn attempted_governed(given_ns: u64, governed: GovernedDeadline) -> Event {
    let Event::Attempted(a) = attempted_with_worker() else {
        unreachable!()
    };
    let mut w = a.worker.unwrap();
    w.limits.wall_clock_deadline_ns = given_ns;
    Event::Attempted(Attempted {
        worker: Some(w),
        governed: Some(governed),
        ..a
    })
}

fn verify(given_ns: u64, governed: GovernedDeadline, exp: &Expectations<'_>) -> Verification {
    let events = [
        proposed(),
        authorized(),
        attempted_governed(given_ns, governed),
        terminal(completed()),
    ];
    let records: Vec<Record> = (1u64..)
        .zip(events)
        .map(|(n, e)| record(n, [0; 32], e))
        .collect();
    let chain = resign_chain(&fixture_signer("kernel-1"), records);
    verify_receipt_chain(&chain, exec_id(), &baseline_trust(), exp)
}

fn has(v: &Verification, code: &FindingCode) -> bool {
    v.findings.iter().any(|f| &f.code == code)
}

#[test]
fn it_round_trips_under_its_own_tag_and_no_other() {
    for governed in [Some(700_000_000), None] {
        let r = record(3, [7; 32], attempted_governed(700_000_000, facts(governed)));
        let bytes = canonical_bytes(&r).unwrap();
        assert!(bytes.starts_with(DOMAIN_TAG_V4));
        assert_eq!(decode_record(&bytes).unwrap(), r);
        let mut old = bytes.clone();
        old[..16].copy_from_slice(DOMAIN_TAG_V2);
        assert!(matches!(
            decode_record(&old),
            Err(DecodeError::BadTagByte("event", 10))
        ));
        for cut in 0..bytes.len() {
            assert!(decode_record(&bytes[..cut]).is_err(), "cut at {cut}");
        }
    }
    let mut plain = canonical_bytes(&record(3, [7; 32], attempted_with_worker())).unwrap();
    assert!(plain.starts_with(DOMAIN_TAG_V2));
    plain[..16].copy_from_slice(DOMAIN_TAG_V4);
    assert!(
        decode_record(&plain).is_err(),
        "a version 2 event under the version 4 tag"
    );
}

#[test]
fn a_bad_name_or_a_missing_worker_binding_cannot_be_written() {
    for name in ["", "a\nb", &"x".repeat(129)] {
        let mut g = facts(None);
        g.agent_id = name.into();
        assert!(canonical_bytes(&record(3, [0; 32], attempted_governed(APPROVED, g))).is_err());
    }
    let Event::Attempted(a) = attempted() else {
        unreachable!()
    };
    let alone = Event::Attempted(Attempted {
        governed: Some(facts(None)),
        ..a
    });
    assert!(canonical_bytes(&record(3, [0; 32], alone)).is_err());
}

#[test]
fn a_shorter_deadline_the_record_explains_passes_and_a_longer_one_never_does() {
    let approved = worker_binding().limits;
    let exp = Expectations {
        worker_limits: Some(&approved),
        ..Expectations::default()
    };
    // (given, governed): shortened, held at the floor, held at the approved maximum, nothing governed
    for (given, governed) in [
        (700_000_000, Some(700_000_000)),
        (500_000_000, Some(1)),
        (APPROVED, Some(u64::MAX)),
        (APPROVED, None),
    ] {
        let v = verify(given, facts(governed), &exp);
        assert!(v.findings.is_empty(), "{given}: {}", v.to_json());
        assert!(v.scope.checked.contains(&Check::GovernedDeadlineConsistent));
        assert!(v.scope.checked.contains(&Check::WorkerLimitsMatchExpected));
    }
    for (given, governed) in [
        (APPROVED + 1, Some(u64::MAX)),
        (APPROVED + 1, None),
        (APPROVED, Some(700_000_000)), // governed, but the run got the maximum anyway
        (700_000_000, None),           // shorter, and nothing recorded says why
    ] {
        let v = verify(given, facts(governed), &Expectations::default());
        assert!(
            has(&v, &FindingCode::GovernedDeadlineContradicted),
            "{given}"
        );
    }
    let mut g = facts(None);
    g.floor_ns = APPROVED + 1;
    let v = verify(APPROVED, g, &Expectations::default());
    assert!(has(&v, &FindingCode::GovernedDeadlineContradicted));
}

#[test]
fn an_auditor_who_expects_another_maximum_or_another_limit_gets_a_finding() {
    let mut lower = worker_binding().limits;
    lower.wall_clock_deadline_ns -= 1;
    let mut memory = worker_binding().limits;
    memory.address_space_bytes += 1;
    for want in [lower, memory] {
        let exp = Expectations {
            worker_limits: Some(&want),
            ..Expectations::default()
        };
        let v = verify(700_000_000, facts(Some(700_000_000)), &exp);
        assert!(has(&v, &FindingCode::WorkerLimitsMismatch));
    }
}
