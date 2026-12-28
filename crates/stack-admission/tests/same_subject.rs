//! The `same_subject` rule (`KernelPolicy::recompute_same_subject`), through
//! the whole pipeline, with decisions the real CNS SuperGate made.
//!
//! With the switch on, a decision that carries the `CNS:same_subject` seat
//! this kernel requires is admitted when the kernel's own recomputation of
//! the agreement verdict equals the one CNS bound, and refused otherwise.
//! With the switch off the same request is refused, as before the switch
//! existed (`tests/admission.rs` pins that for the default policy).
//!
//! Every key is a TEST FIXTURE (tests/common/mod.rs).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use serde_json::{json, Value};
use stack_admission::{
    AdmissionResult, BindingFinding, KernelPolicy, RefusalReason, Refused, Stage, SAME_SUBJECT_SEAT,
};
use stack_receipt::{decision_root, Expectations, GatePosition, State};
use stack_trident::TridentConfig;

const CASES: [&str; 2] = ["same_subject_all_pass", "same_subject_own_records"];
const RESULT: &[u8] = stack_admission::RETURN_BYTES_RESULT;

/// The kernel policy for a CNS roster built with `same_subject=`.
fn same_subject_policy(recompute_same_subject: bool) -> KernelPolicy {
    let mut p = policy();
    p.required_seats.insert(0, SAME_SUBJECT_SEAT.to_owned());
    p.seat_positions
        .insert(SAME_SUBJECT_SEAT.to_owned(), GatePosition::Alpha);
    p.recompute_same_subject = recompute_same_subject;
    p.validate().unwrap();
    p
}

/// A fixture case as a `same_subject` request carries it: the subject is the
/// identity and the digest CNS's seats agreed on, and `subject_digest` is
/// the kernel's digest of that subject, which the capability binds.
fn agreed(case: &Value) -> Value {
    with_subject(
        case,
        json!({"identity": case["identity"], "digest": case["subject_digest"]}),
    )
}

fn with_subject(case: &Value, subject: Value) -> Value {
    let limits = TridentConfig::production(KERNEL).limits();
    let mut c = case.clone();
    c["subject_digest"] = json!(stack_admission::binding::subject_digest(&subject, &limits)
        .unwrap()
        .to_hex());
    c["subject"] = subject;
    c
}

fn binding(r: &Refused) -> Vec<BindingFinding> {
    match (&r.stage, &r.reason) {
        (Stage::Binding, RefusalReason::Binding(f)) => f.clone(),
        other => panic!("expected a binding refusal, got {other:?}"),
    }
}

/// Refuses `case` under `policy` and returns the binding findings, after
/// asserting the rejection was recorded and nothing ran.
fn refused(label: &str, policy: KernelPolicy, case: &Value) -> Vec<BindingFinding> {
    let dir = TempDir::new(label);
    let h = Builder::new(dir.path()).policy(policy).start();
    let r = h.refusal(honest_payload(case, "echo"));
    h.assert_rejected_recorded(&r);
    assert_eq!(h.runs(), 0);
    binding(&r)
}

#[test]
fn with_the_switch_on_a_same_subject_decision_runs_and_its_receipt_log_verifies() {
    for name in CASES {
        let case = agreed(&common::case(name));
        assert_eq!(case["allowed"], json!(true), "CNS passed it");
        let policy = same_subject_policy(true);
        let roster = policy.roster_policy();
        let dir = TempDir::new("same-subject-on");
        let h = Builder::new(dir.path()).policy(policy).start();
        let s = match h.process(honest_payload(&case, "echo")) {
            AdmissionResult::Success(s) => s,
            other => panic!("{name}: expected success, got {other:?}"),
        };
        assert_eq!(s.result, RESULT, "{name}");
        assert_eq!(h.runs(), 1, "{name}");

        // An auditor with the subject the request carried and this kernel's roster.
        let content = stack_admission::cns_value(&case["subject"]).unwrap();
        let v = h.verify_log(Expectations {
            subject_content: Some(&content),
            roster_policy: Some(&roster),
            result_bytes: Some(RESULT),
            worker_image_sha256: Some(&expected_worker_image()),
            ..Expectations::default()
        });
        assert_eq!(
            v.state,
            State::VerifiedWithLimitations,
            "{name}: {}",
            v.to_json()
        );
        assert!(v.findings.is_empty(), "{name}: {}", v.to_json());
        assert_eq!(v.executions.len(), 1, "{name}");
        if name == "same_subject_own_records" {
            // No verdict of this decision names the document, so the name can only be in the
            // log as the recorded subject identity.
            let log = h.receipt_bytes();
            assert!(
                log.windows(b"invoice-42".len()).any(|w| w == b"invoice-42"),
                "the subject's identity is recorded"
            );
        }
        drop(h);
    }
}

#[test]
fn with_the_switch_off_the_same_request_is_refused() {
    for name in CASES {
        let case = agreed(&common::case(name));
        let f = refused("same-subject-off", same_subject_policy(false), &case);
        assert!(
            f.contains(&BindingFinding::VerdictNotBoundToSubject {
                gate: "same_subject".into()
            }),
            "{name}: {f:?}"
        );
        assert!(
            f.contains(&BindingFinding::IdentityDisagreement),
            "{name}: {f:?}"
        );
        assert!(
            !f.contains(&BindingFinding::AgreementNotRecomputed),
            "{name}: the rule did not run: {f:?}"
        );
    }
}

#[test]
fn the_content_itself_is_not_a_same_subject_subject() {
    // The fixture case as generated: its subject is the invoice content, not an identity and a digest.
    let case = common::case("same_subject_own_records");
    let f = refused("same-subject-content", same_subject_policy(true), &case);
    assert_eq!(f, vec![BindingFinding::SubjectNotAgreementShaped]);
}

#[test]
fn a_subject_whose_identity_the_receipt_cannot_record_is_refused_and_the_refusal_is_recorded() {
    let case = common::case("same_subject_own_records");
    for identity in ["a".repeat(1025), "invoice-42\n".to_owned()] {
        let subject = json!({"identity": identity, "digest": case["subject_digest"]});
        let f = refused(
            "same-subject-identity",
            same_subject_policy(true),
            &with_subject(&case, subject),
        );
        assert_eq!(f, vec![BindingFinding::SubjectNotAgreementShaped]);
    }
}

#[test]
fn a_genuine_decision_cannot_be_used_for_another_document() {
    let case = common::case("same_subject_own_records");
    for (what, subject) in [
        (
            "another digest",
            json!({"identity": case["identity"], "digest": "0".repeat(64)}),
        ),
        (
            "another name",
            json!({"identity": "invoice-43", "digest": case["subject_digest"]}),
        ),
    ] {
        // The requester holds a capability for the subject it names, so only the binding check refuses.
        let f = refused(
            "same-subject-other",
            same_subject_policy(true),
            &with_subject(&case, subject),
        );
        assert_eq!(f, vec![BindingFinding::AgreementNotRecomputed], "{what}");
    }
}

#[test]
fn a_seat_added_after_cns_decided_is_refused_even_when_re_rooted() {
    let mut case = agreed(&common::case("same_subject_own_records"));
    case["seats"]
        .as_array_mut()
        .unwrap()
        .push(json!("HERALD:confidence"));
    case["verdicts"].as_array_mut().unwrap().push(json!({
        "gate": "confidence", "position": "omega", "outcome": "pass",
        "subject": "confidence-record", "digest": "1".repeat(64),
    }));
    let seats: Vec<String> = case["seats"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect();
    let verdicts: Vec<stack_receipt::Verdict> = case["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| stack_receipt::Verdict {
            gate: v["gate"].as_str().unwrap().to_owned(),
            position: GatePosition::parse(v["position"].as_str().unwrap()).unwrap(),
            outcome: stack_receipt::GateOutcome::parse(v["outcome"].as_str().unwrap()).unwrap(),
            subject: v["subject"].as_str().unwrap().to_owned(),
            digest: v["digest"].as_str().unwrap().to_owned(),
        })
        .collect();
    case["root"] = json!(decision_root(&seats, &verdicts).to_hex());
    let f = refused("same-subject-added", same_subject_policy(true), &case);
    assert_eq!(f, vec![BindingFinding::AgreementNotRecomputed]);
}
