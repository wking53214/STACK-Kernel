//! The kernel with its receipt key held outside the kernel process: every
//! receipt is signed by a separate signer and checked against the trusted
//! public key before it is written. If that signer is down or answers badly
//! the kernel refuses, and the worker never runs. Every key is a TEST FIXTURE
//! (tests/common/mod.rs).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use common::*;
use ed25519_dalek::{Signer, SigningKey};
use stack_receipt::{ExternalSignFailure, ExternalSigner};

fn kernel_key() -> SigningKey {
    SigningKey::from_bytes(&fixture_bytes32(&format!("receipt {KERNEL}")))
}

/// A request the kernel should admit and run: the echo worker under an all-pass decision.
fn request(h: &Harness) -> Vec<u8> {
    let case = all_pass();
    let spec = CapSpec::for_case(&case, "echo", RESOURCE);
    h.envelope(payload_with(&case, &spec.issue(), "echo", RESOURCE))
}

#[test]
fn a_kernel_whose_key_is_held_by_a_separate_signer_admits_runs_and_writes_receipts_that_verify() {
    let tmp = TempDir::new("ext-signer-ok");
    let calls = Arc::new(AtomicUsize::new(0));
    let (key, seen) = (kernel_key(), Arc::clone(&calls));
    let signer = ExternalSigner::new(
        receipt_public_key(KERNEL),
        Box::new(move |message| {
            seen.fetch_add(1, Ordering::SeqCst);
            Ok(key.sign(message).to_bytes())
        }),
    );
    let h = Builder::new(tmp.path())
        .receipt_signer(Box::new(signer))
        .start();
    let result = h.admission.process(&request(&h));
    assert!(result.is_success(), "{result:?}");
    assert_eq!(h.runs.load(Ordering::SeqCst), 1);
    assert!(
        calls.load(Ordering::SeqCst) >= 2,
        "at least the write-ahead and the terminal receipt were signed outside"
    );

    let exp = stack_receipt::Expectations {
        kernel_id: Some(KERNEL),
        audience: Some(KERNEL),
        ..stack_receipt::Expectations::default()
    };
    let log = stack_receipt::verify_log_bytes(
        &std::fs::read(receipts_path(&h.dir)).unwrap(),
        &receipt_trust(),
        &exp,
    );
    assert!(log.findings.is_empty(), "{}", log.to_json());
}

#[test]
fn when_the_separate_signer_is_down_the_kernel_refuses_and_nothing_runs() {
    let tmp = TempDir::new("ext-signer-down");
    let signer = ExternalSigner::new(
        receipt_public_key(KERNEL),
        Box::new(|_| Err(ExternalSignFailure)),
    );
    let h = Builder::new(tmp.path())
        .receipt_signer(Box::new(signer))
        .start();
    let result = h.admission.process(&request(&h));
    assert!(
        !result.is_success(),
        "a kernel that cannot sign must not succeed: {result:?}"
    );
    assert_eq!(
        h.runs.load(Ordering::SeqCst),
        0,
        "the worker must not run without a write-ahead receipt"
    );
}

#[test]
fn when_the_separate_signer_answers_with_a_bad_signature_the_kernel_refuses_and_nothing_runs() {
    let tmp = TempDir::new("ext-signer-bad");
    let key = kernel_key();
    let signer = ExternalSigner::new(
        receipt_public_key(KERNEL),
        Box::new(move |message| {
            let mut signature = key.sign(message).to_bytes();
            signature[0] ^= 1;
            Ok(signature)
        }),
    );
    let h = Builder::new(tmp.path())
        .receipt_signer(Box::new(signer))
        .start();
    let result = h.admission.process(&request(&h));
    assert!(!result.is_success(), "{result:?}");
    assert_eq!(h.runs.load(Ordering::SeqCst), 0);
}
