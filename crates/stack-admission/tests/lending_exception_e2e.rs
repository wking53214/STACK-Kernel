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
use stack_admission::{execution_binding, KernelPolicy, RefusalReason, Stage};
use stack_authority::AuthzError;
use stack_lending_exception::{policy_entry, ExceptionRecord, OPERATION, WORKER};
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
    ExceptionRecord::new(application, "REGB-ADVERSE-ACTION-REASON", reason, "officer-17").unwrap()
}

/// A capability for exactly `approved`, bound to the digest of its arguments.
fn cap_for(case: &Value, approved: &ExceptionRecord, p: &KernelPolicy) -> Vec<u8> {
    let mut spec = CapSpec::for_case(case, OPERATION, &approved.resource());
    spec.binding = Some(execution_binding(&approved.canonical_args().unwrap(), WORKER, &p.limits));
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
    assert_eq!(attempts[0].argument_digest.to_hex(), hex::encode(approved.args_digest().unwrap()));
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
    assert_eq!(r.reason, RefusalReason::Authorization(AuthzError::ArgsMismatch));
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
    assert_eq!(r.reason, RefusalReason::Authorization(AuthzError::ResourceDenied));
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
    assert_eq!(r.reason, RefusalReason::Authorization(AuthzError::ArgsMismatch));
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
    assert_eq!(r.reason, RefusalReason::UnknownOperation(OPERATION.to_owned()));
    h.assert_rejected_recorded(&r);
    assert_eq!(h.runs.load(Ordering::SeqCst), 0);
}
