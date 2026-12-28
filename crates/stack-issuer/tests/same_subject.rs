//! The `same_subject` rule (`KernelPolicy::recompute_same_subject`) at the issuer, with
//! decisions the real CNS SuperGate made. The issuer signs exactly what the kernel would
//! admit, and gives its decision verifier the digest the seats agreed on, which is the digest
//! a CNS decision receipt names for such a decision. Keys are TEST FIXTURES.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use ed25519_dalek::Signer as _;
use serde_json::{json, Value};
use stack_admission::{
    execution_binding, BindingFinding, KernelPolicy, WorkerKind, SAME_SUBJECT_SEAT,
};
use stack_authority::{ActionRequest, AuthzError, Digest32, ManualClock, ResourceScope, ScopeKind};
use stack_issuer::{
    AttesterKey, CnsReceiptVerifier, IssuanceRequest, IssueError, Issuer, IssuerConfig,
    ReceiptFields,
};
use stack_receipt::GatePosition;
use stack_trident::canonical::to_canonical_bytes;

const CASES: [&str; 2] = ["same_subject_all_pass", "same_subject_own_records"];

/// The kernel policy for a CNS roster built with `same_subject=`.
fn same_subject_policy(recompute_same_subject: bool) -> KernelPolicy {
    let mut p = kernel_policy();
    p.required_seats.insert(0, SAME_SUBJECT_SEAT.to_owned());
    p.seat_positions
        .insert(SAME_SUBJECT_SEAT.to_owned(), GatePosition::Alpha);
    p.recompute_same_subject = recompute_same_subject;
    p.validate().unwrap();
    p
}

/// An issuer built from `policy` whose verifier requires a CNS decision receipt.
fn issuer(policy: &KernelPolicy, log: &SharedLog) -> Issuer {
    let config = IssuerConfig::from_kernel_policy(
        policy,
        ISSUER,
        POLICY_REF,
        canonical_limits(),
        MAX_LIFETIME_MS,
        ROOTS,
        default_caps(),
    )
    .unwrap();
    let keys = vec![AttesterKey {
        key: public_key("cns-attester"),
        not_before_ms: T0 - HOUR,
        not_after_ms: T0 + DAY,
    }];
    let verifier =
        CnsReceiptVerifier::new(keys, 5 * 60 * 1000, 5_000, Box::new(ManualClock::new(T0)))
            .unwrap();
    Issuer::new(
        config,
        Box::new(FixtureSigner::honest(ISSUER)),
        Box::new(CounterEntropy::default()),
        Box::new(log.clone()),
        Box::new(ManualClock::new(T0)),
        Box::new(verifier),
        Box::new(FixtureAuthorizer::default()),
    )
    .unwrap()
}

/// The subject a `same_subject` request carries for a fixture case: the identity and the
/// digest CNS's seats agreed on.
fn agreed_subject(case: &Value) -> Value {
    json!({"identity": case["identity"], "digest": case["subject_digest"]})
}

fn request(case: &Value, subject: Value) -> IssuanceRequest {
    IssuanceRequest {
        requester: "requester-1".into(),
        subject,
        decision: decision_of(case),
        operation: "echo".into(),
        resources: vec![ResourceScope::new(ScopeKind::Exact, "/data/a").unwrap()],
        args: json!({"target": "a"}),
        lifetime_ms: 60_000,
    }
}

/// A receipt signed by the fixture CNS key that names `subject_digest` and the case's root.
fn receipt(case: &Value, subject_digest: Digest32) -> Vec<u8> {
    let fields = ReceiptFields {
        key_id: public_key("cns-attester").key_id(),
        subject_digest,
        decision_root: Digest32::from_hex(case["root"].as_str().unwrap()).unwrap(),
        issued_at_ms: T0,
        expires_at_ms: T0 + 60_000,
        nonce: [7; 16],
    };
    let sig = signing_key("cns-attester").sign(&fields.signed_bytes());
    fields.encode(&sig.to_bytes())
}

/// The digest CNS records for a `same_subject` decision and writes into its receipt: the one
/// the seats agreed on.
fn agreed_digest(case: &Value) -> Digest32 {
    Digest32::from_hex(case["subject_digest"].as_str().unwrap()).unwrap()
}

#[test]
fn with_the_switch_on_a_receipt_for_the_agreed_digest_lets_the_issuer_sign() {
    for name in CASES {
        let case = case(name);
        let log = SharedLog::default();
        let issuer = issuer(&same_subject_policy(true), &log);
        let issued = issuer
            .issue_with_receipt(
                &request(&case, agreed_subject(&case)),
                Some(&receipt(&case, agreed_digest(&case))),
            )
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert!(!issued.wire.is_empty(), "{name}");
        assert_eq!(log.count(), 1, "{name}");
    }
}

#[test]
fn a_receipt_that_names_the_digest_of_the_subject_map_is_not_what_cns_decided_about() {
    let case = case("same_subject_own_records");
    let subject = agreed_subject(&case);
    let of_the_map =
        stack_admission::binding::subject_digest(&subject, &canonical_limits()).unwrap();
    assert_ne!(of_the_map, agreed_digest(&case));
    let log = SharedLog::default();
    let issuer = issuer(&same_subject_policy(true), &log);
    let err = issuer
        .issue_with_receipt(&request(&case, subject), Some(&receipt(&case, of_the_map)))
        .unwrap_err();
    assert!(matches!(err, IssueError::DecisionNotVerified(_)), "{err:?}");
    assert_eq!(log.count(), 0);
}

#[test]
fn with_the_switch_off_the_issuer_refuses_the_same_request() {
    for name in CASES {
        let case = case(name);
        let log = SharedLog::default();
        let issuer = issuer(&same_subject_policy(false), &log);
        let err = issuer
            .issue_with_receipt(
                &request(&case, agreed_subject(&case)),
                Some(&receipt(&case, agreed_digest(&case))),
            )
            .unwrap_err();
        match err {
            IssueError::DecisionRefused(f) => {
                assert!(
                    f.contains(&BindingFinding::VerdictNotBoundToSubject {
                        gate: "same_subject".into()
                    }),
                    "{name}: {f:?}"
                );
            }
            other => panic!("{name}: {other:?}"),
        }
        assert_eq!(log.count(), 0, "{name}");
    }
}

#[test]
fn a_genuine_decision_and_receipt_cannot_be_used_for_another_document() {
    let case = case("same_subject_own_records");
    for (what, subject) in [
        (
            "another digest",
            json!({"identity": case["identity"], "digest": "0".repeat(64)}),
        ),
        (
            "another name",
            json!({"identity": "invoice-43", "digest": case["subject_digest"]}),
        ),
        ("the content itself", case["subject"].clone()),
    ] {
        let log = SharedLog::default();
        let issuer = issuer(&same_subject_policy(true), &log);
        let err = issuer
            .issue_with_receipt(
                &request(&case, subject),
                Some(&receipt(&case, agreed_digest(&case))),
            )
            .unwrap_err();
        assert!(
            matches!(err, IssueError::DecisionRefused(_)),
            "{what}: {err:?}"
        );
        assert_eq!(log.count(), 0, "{what}");
    }
}

#[test]
fn the_capability_binds_the_subject_the_kernel_digests_and_the_real_authority_accepts_it_once() {
    let case = case("same_subject_own_records");
    let subject = agreed_subject(&case);
    let policy = same_subject_policy(true);
    let log = SharedLog::default();
    let issued = issuer(&policy, &log)
        .issue_with_receipt(
            &request(&case, subject.clone()),
            Some(&receipt(&case, agreed_digest(&case))),
        )
        .unwrap();

    // The kernel's view: its own digest of the subject it was handed, and the recomputed root.
    let canonical = to_canonical_bytes(&json!({"target": "a"}), &canonical_limits()).unwrap();
    let view = |subject_digest: Digest32| ActionRequest {
        subject_digest,
        decision_root: Digest32::from_hex(case["root"].as_str().unwrap()).unwrap(),
        operation: "echo".into(),
        resource: "/data/a".into(),
        execution: Some(execution_binding(
            &canonical,
            WorkerKind::ReturnBytes,
            &policy.limits,
        )),
    };
    let of_the_map =
        stack_admission::binding::subject_digest(&subject, &canonical_limits()).unwrap();
    let (authority, store) = verifier();
    let clock = ManualClock::new(T0 + 1_000);

    // It is not a capability for the agreed digest itself: the kernel never requests that.
    assert!(authority
        .authorize(&issued.wire, &view(agreed_digest(&case)), &clock, &store)
        .is_err());
    let action = authority
        .authorize(&issued.wire, &view(of_the_map), &clock, &store)
        .unwrap();
    assert_eq!(action.operation(), "echo");
    assert_eq!(
        authority
            .authorize(&issued.wire, &view(of_the_map), &clock, &store)
            .unwrap_err(),
        AuthzError::Replay
    );
}
