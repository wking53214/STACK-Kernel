//! The first lending operation through the real kernel: a fair-lending
//! exception. A capability binds the SHA-256 of the exact exception record, so
//! the kernel admits that record and refuses anything that differs from what was
//! approved. The worker is a placeholder, so these tests show what was
//! AUTHORIZED and RECORDED, not that any override was applied. Every key is a
//! TEST FIXTURE (tests/common/mod.rs).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::atomic::Ordering;

use common::*;
use serde_json::Value;
use stack_admission::{execution_binding, KernelPolicy, RefusalReason, Stage, WorkerKind};
use stack_authority::AuthzError;
use stack_lending_exception::{
    issued_from_record, policy_entry, reconcile_issuance, used_from_receipts, verify_exception,
    ExceptionRecord, IssuanceFinding, NotApproved, OPERATION, WORKER,
};
use stack_receipt::Event;

const APP: &str = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11";
const OTHER_APP: &str = "cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33";
const REASON: &str = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22";
const OTHER_REASON: &str = "dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44";

fn exception_policy() -> KernelPolicy {
    let mut p = policy();
    let (operation, worker) = policy_entry();
    p.operations.insert(operation, worker);
    p.require_one_time_capabilities = true;
    p.refuse_arguments = false; // the arguments are the point: the capability binds them
    p.require_execution_binding = true;
    p
}

fn record(application: &str, reason: &str) -> ExceptionRecord {
    ExceptionRecord::new(
        application,
        "REGB-ADVERSE-ACTION-REASON",
        reason,
        "officer-17",
    )
    .unwrap()
}

/// A capability for exactly `approved`, bound to the digest of its arguments.
fn cap_for(case: &Value, approved: &ExceptionRecord, p: &KernelPolicy) -> Vec<u8> {
    let mut spec = CapSpec::for_case(case, OPERATION, &approved.resource());
    spec.binding = Some(execution_binding(
        &approved.canonical_args().unwrap(),
        WORKER,
        &p.limits,
    ));
    spec.issue()
}

/// A request to record `asked`, presenting `cap`.
fn request(case: &Value, cap: &[u8], asked: &ExceptionRecord) -> Value {
    let mut payload = payload_with(case, cap, OPERATION, &asked.resource());
    payload["args"] = asked.args();
    payload
}

#[test]
fn the_approved_record_is_admitted_run_and_recorded_with_the_digest_of_its_arguments() {
    let dir = TempDir::new("lend-ok");
    let p = exception_policy();
    let h = Builder::new(dir.path()).policy(p.clone()).start();
    let case = all_pass();
    let approved = record(APP, REASON);
    let cap = cap_for(&case, &approved, &p);

    let result = h.process(request(&case, &cap, &approved));
    assert!(result.is_success(), "{result:?}");
    assert_eq!(h.runs.load(Ordering::SeqCst), 1);

    let log = stack_receipt::parse_log(&std::fs::read(receipts_path(&h.dir)).unwrap()).unwrap();
    let attempts: Vec<_> = log
        .records
        .iter()
        .filter_map(|r| match &r.record().event {
            Event::Attempted(a) => Some(a.action.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].operation, OPERATION);
    assert_eq!(attempts[0].resource, approved.resource());
    assert_eq!(
        attempts[0].argument_digest.to_hex(),
        hex::encode(approved.args_digest().unwrap())
    );
}

#[test]
fn a_record_that_differs_from_the_one_approved_is_refused_and_nothing_runs() {
    let dir = TempDir::new("lend-differs");
    let p = exception_policy();
    let h = Builder::new(dir.path()).policy(p.clone()).start();
    let case = all_pass();
    let approved = record(APP, REASON);
    let cap = cap_for(&case, &approved, &p);

    // Same application and resource, but a different written reason than the approvers saw.
    let swapped = record(APP, OTHER_REASON);
    let r = h.refusal(request(&case, &cap, &swapped));
    assert_eq!(r.stage, Stage::Authorization);
    assert_eq!(
        r.reason,
        RefusalReason::Authorization(AuthzError::ArgsMismatch)
    );
    h.assert_rejected_recorded(&r);
    assert_eq!(h.runs.load(Ordering::SeqCst), 0);
}

#[test]
fn the_capability_cannot_be_moved_to_another_application() {
    let dir = TempDir::new("lend-resource");
    let p = exception_policy();
    let h = Builder::new(dir.path()).policy(p.clone()).start();
    let case = all_pass();
    let cap = cap_for(&case, &record(APP, REASON), &p);

    let other = record(OTHER_APP, REASON);
    let r = h.refusal(request(&case, &cap, &other));
    assert_eq!(r.stage, Stage::Authorization);
    assert_eq!(
        r.reason,
        RefusalReason::Authorization(AuthzError::ResourceDenied)
    );
    h.assert_rejected_recorded(&r);
    assert_eq!(h.runs.load(Ordering::SeqCst), 0);
}

#[test]
fn a_request_with_no_arguments_is_refused_when_the_capability_binds_them() {
    let dir = TempDir::new("lend-noargs");
    let p = exception_policy();
    let h = Builder::new(dir.path()).policy(p.clone()).start();
    let case = all_pass();
    let approved = record(APP, REASON);
    let cap = cap_for(&case, &approved, &p);

    let payload = payload_with(&case, &cap, OPERATION, &approved.resource());
    let r = h.refusal(payload);
    assert_eq!(r.stage, Stage::Authorization);
    assert_eq!(
        r.reason,
        RefusalReason::Authorization(AuthzError::ArgsMismatch)
    );
    h.assert_rejected_recorded(&r);
    assert_eq!(h.runs.load(Ordering::SeqCst), 0);
}

#[test]
fn the_capability_works_once() {
    let dir = TempDir::new("lend-once");
    let p = exception_policy();
    let h = Builder::new(dir.path()).policy(p.clone()).start();
    let case = all_pass();
    let approved = record(APP, REASON);
    let cap = cap_for(&case, &approved, &p);

    assert!(h.process(request(&case, &cap, &approved)).is_success());
    let r = h.refusal(request(&case, &cap, &approved));
    assert_eq!(r.stage, Stage::Authorization);
    assert_eq!(r.reason, RefusalReason::Authorization(AuthzError::Replay));
    h.assert_rejected_recorded(&r);
    assert_eq!(h.runs.load(Ordering::SeqCst), 1);
}

#[test]
fn a_kernel_whose_policy_does_not_list_the_operation_refuses_it() {
    let dir = TempDir::new("lend-unlisted");
    let mut p = exception_policy();
    p.operations.remove(OPERATION);
    let h = Builder::new(dir.path()).policy(p.clone()).start();
    let case = all_pass();
    let approved = record(APP, REASON);
    let cap = cap_for(&case, &approved, &p);

    let r = h.refusal(request(&case, &cap, &approved));
    assert_eq!(r.stage, Stage::Authorization);
    assert_eq!(
        r.reason,
        RefusalReason::UnknownOperation(OPERATION.to_owned())
    );
    h.assert_rejected_recorded(&r);
    assert_eq!(h.runs.load(Ordering::SeqCst), 0);
}

// ---- the lender's check on a receipt ----

fn expectations() -> stack_receipt::Expectations<'static> {
    stack_receipt::Expectations {
        kernel_id: Some(KERNEL),
        audience: Some(KERNEL),
        ..stack_receipt::Expectations::default()
    }
}

/// A capability for `approved` and the id it carries.
fn cap_with_id(
    case: &Value,
    approved: &ExceptionRecord,
    p: &KernelPolicy,
) -> (Vec<u8>, String, String) {
    let mut spec = CapSpec::for_case(case, OPERATION, &approved.resource());
    spec.binding = Some(execution_binding(
        &approved.canonical_args().unwrap(),
        WORKER,
        &p.limits,
    ));
    let (id, issuer) = (spec.cap_id.clone(), spec.issuer_id.clone());
    (spec.issue(), id, issuer)
}

fn receipt_bytes(h: &Harness) -> Vec<u8> {
    std::fs::read(receipts_path(&h.dir)).unwrap()
}

/// One approved record run once through the kernel; returns the harness and the record.
fn approved_run(label: &str) -> (Harness, TempDir, ExceptionRecord, String, String) {
    let dir = TempDir::new(label);
    let p = exception_policy();
    let h = Builder::new(dir.path()).policy(p.clone()).start();
    let case = all_pass();
    let approved = record(APP, REASON);
    let (cap, cap_id, issuer) = cap_with_id(&case, &approved, &p);
    assert!(h.process(request(&case, &cap, &approved)).is_success());
    (h, dir, approved, cap_id, issuer)
}

#[test]
fn the_lender_accepts_the_genuine_receipt_and_learns_which_capability_authorized_it() {
    let (h, _dir, approved, cap_id, issuer) = approved_run("lend-verify-ok");
    let got = verify_exception(
        &receipt_bytes(&h),
        &receipt_trust(),
        &expectations(),
        &approved,
    )
    .unwrap();
    assert_eq!(got.cap_id, cap_id);
    assert_eq!(got.issuer_id, issuer);
}

#[test]
fn a_receipt_for_one_record_does_not_vouch_for_another() {
    let (h, _dir, _approved, _id, _issuer) = approved_run("lend-verify-other");
    let other_reason = record(APP, OTHER_REASON);
    let other_app = record(OTHER_APP, REASON);
    for other in [other_reason, other_app] {
        assert_eq!(
            verify_exception(
                &receipt_bytes(&h),
                &receipt_trust(),
                &expectations(),
                &other
            )
            .unwrap_err(),
            NotApproved::NotFound
        );
    }
}

#[test]
fn a_tampered_receipt_log_is_not_accepted() {
    let (h, _dir, approved, _id, _issuer) = approved_run("lend-verify-tamper");
    let genuine = receipt_bytes(&h);
    let mut hits = 0;
    for at in [genuine.len() / 3, genuine.len() / 2, genuine.len() - 40] {
        let mut bad = genuine.clone();
        bad[at] ^= 0xFF;
        assert_eq!(
            verify_exception(&bad, &receipt_trust(), &expectations(), &approved).unwrap_err(),
            NotApproved::LogNotVerified("Rejected".to_owned()),
            "flipped byte {at}"
        );
        hits += 1;
    }
    assert_eq!(hits, 3);
}

#[test]
fn a_log_checked_against_keys_the_lender_does_not_trust_is_not_accepted() {
    let (h, _dir, approved, _id, _issuer) = approved_run("lend-verify-keys");
    let nothing = stack_receipt::TrustedReceiptKeys::new(16);
    assert_eq!(
        verify_exception(&receipt_bytes(&h), &nothing, &expectations(), &approved).unwrap_err(),
        NotApproved::LogNotVerified("Rejected".to_owned())
    );
}

#[test]
fn a_log_from_a_kernel_the_lender_did_not_expect_is_not_accepted() {
    let (h, _dir, approved, _id, _issuer) = approved_run("lend-verify-kernel");
    let expect_other = stack_receipt::Expectations {
        kernel_id: Some("some-other-kernel"),
        audience: Some("some-other-kernel"),
        ..stack_receipt::Expectations::default()
    };
    assert_eq!(
        verify_exception(
            &receipt_bytes(&h),
            &receipt_trust(),
            &expect_other,
            &approved
        )
        .unwrap_err(),
        NotApproved::LogNotVerified("Rejected".to_owned())
    );
}

#[test]
fn a_refused_request_leaves_no_receipt_that_vouches_for_the_approved_record() {
    let dir = TempDir::new("lend-verify-refused");
    let p = exception_policy();
    let h = Builder::new(dir.path()).policy(p.clone()).start();
    let case = all_pass();
    let approved = record(APP, REASON);
    let (cap, _, _) = cap_with_id(&case, &approved, &p);
    // Presented with different arguments than the capability bound: refused, and recorded as refused.
    let r = h.refusal(request(&case, &cap, &record(APP, OTHER_REASON)));
    assert_eq!(
        r.reason,
        RefusalReason::Authorization(AuthzError::ArgsMismatch)
    );
    assert_eq!(
        verify_exception(
            &receipt_bytes(&h),
            &receipt_trust(),
            &expectations(),
            &approved
        )
        .unwrap_err(),
        NotApproved::NotFound
    );
}

#[test]
fn an_attempt_whose_worker_crashed_is_not_accepted_as_recorded() {
    let dir = TempDir::new("lend-verify-crash");
    let mut p = exception_policy();
    p.operations.insert(OPERATION.to_owned(), WorkerKind::Crash);
    let h = Builder::new(dir.path()).policy(p.clone()).start();
    let case = all_pass();
    let approved = record(APP, REASON);
    let mut spec = CapSpec::for_case(&case, OPERATION, &approved.resource());
    spec.binding = Some(execution_binding(
        &approved.canonical_args().unwrap(),
        WorkerKind::Crash,
        &p.limits,
    ));
    let cap = spec.issue();
    let result = h.process(request(&case, &cap, &approved));
    assert!(
        !result.is_success(),
        "a crashed worker must not be a success: {result:?}"
    );
    assert_eq!(h.runs.load(Ordering::SeqCst), 1, "it was attempted");
    assert_eq!(
        verify_exception(
            &receipt_bytes(&h),
            &receipt_trust(),
            &expectations(),
            &approved
        )
        .unwrap_err(),
        NotApproved::NotCompleted
    );
}

// ---- issued versus used ----

fn issued_line(cap_id: &str, digest_hex: &str, operation: &str) -> String {
    format!("1800000000000 issued slip {cap_id} digest {digest_hex} operation {operation} approvers [aaaa1111,bbbb2222]\n")
}

#[test]
fn a_used_capability_that_the_issuer_recorded_reconciles_cleanly() {
    let (h, _dir, approved, cap_id, _) = approved_run("lend-issued-ok");
    let log = receipt_bytes(&h);
    let digest = verify_exception(&log, &receipt_trust(), &expectations(), &approved)
        .unwrap()
        .cap_digest
        .to_hex();
    let used = used_from_receipts(&log, &receipt_trust(), &expectations()).unwrap();
    assert_eq!(used.len(), 1);
    let issued = issued_from_record(&issued_line(&cap_id, &digest, OPERATION));
    assert_eq!(reconcile_issuance(&issued, &used), vec![]);
}

#[test]
fn a_capability_the_kernel_used_but_the_issuer_never_recorded_is_an_alarm() {
    let (h, _dir, _approved, cap_id, _) = approved_run("lend-issued-missing");
    let used = used_from_receipts(&receipt_bytes(&h), &receipt_trust(), &expectations()).unwrap();
    let found = reconcile_issuance(&issued_from_record(""), &used);
    assert_eq!(found, vec![IssuanceFinding::UsedNotIssued { cap_id }]);
    assert!(found[0].is_alarm());
}

#[test]
fn a_slip_the_issuer_signed_that_differs_from_the_one_the_kernel_used_is_an_alarm() {
    let (h, _dir, _approved, cap_id, _) = approved_run("lend-issued-differs");
    let used = used_from_receipts(&receipt_bytes(&h), &receipt_trust(), &expectations()).unwrap();
    let other = "00".repeat(32);
    let found = reconcile_issuance(
        &issued_from_record(&issued_line(&cap_id, &other, OPERATION)),
        &used,
    );
    assert_eq!(found, vec![IssuanceFinding::DigestDiffers { cap_id }]);
}

#[test]
fn a_slip_issued_for_another_operation_does_not_count_as_issued_here() {
    let (h, _dir, approved, cap_id, _) = approved_run("lend-issued-other-op");
    let log = receipt_bytes(&h);
    let digest = verify_exception(&log, &receipt_trust(), &expectations(), &approved)
        .unwrap()
        .cap_digest
        .to_hex();
    let used = used_from_receipts(&log, &receipt_trust(), &expectations()).unwrap();
    let found = reconcile_issuance(
        &issued_from_record(&issued_line(&cap_id, &digest, "zts.release")),
        &used,
    );
    assert_eq!(found, vec![IssuanceFinding::UsedNotIssued { cap_id }]);
}

#[test]
fn a_tampered_receipt_log_cannot_be_reconciled() {
    let (h, _dir, _approved, _, _) = approved_run("lend-issued-tamper");
    let mut log = receipt_bytes(&h);
    let mid = log.len() / 2;
    log[mid] ^= 0x01;
    assert!(used_from_receipts(&log, &receipt_trust(), &expectations()).is_err());
}
