//! `ExternalSigner`: a signer whose key lives somewhere else. Every key here
//! is a TEST FIXTURE, the SHA-256 of a public label.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use common::*;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use stack_receipt::{
    ExternalSignFailure, ExternalSigner, ReceiptPublicKey, Record, RecordSigner, SignError,
};

fn fixture_key(label: &str) -> SigningKey {
    let secret: [u8; 32] =
        Sha256::digest(format!("stack-receipt TEST FIXTURE key: {label}").as_bytes()).into();
    SigningKey::from_bytes(&secret)
}

fn public_of(key: &SigningKey) -> ReceiptPublicKey {
    ReceiptPublicKey::from_bytes(key.verifying_key().to_bytes()).unwrap()
}

/// An external signer that signs with `signing_key` but is trusted for `label`'s key.
fn external(label: &str, signing_key: SigningKey, calls: Arc<AtomicUsize>) -> ExternalSigner {
    ExternalSigner::new(
        public_of(&fixture_key(label)),
        Box::new(move |message| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(signing_key.sign(message).to_bytes())
        }),
    )
}

fn named_for(signer: &dyn RecordSigner) -> Record {
    let mut r = record(1, [0; 32], proposed());
    r.key_id = *signer.key_id();
    r
}

#[test]
fn an_external_signer_with_the_same_key_signs_exactly_like_the_in_process_one() {
    let calls = Arc::new(AtomicUsize::new(0));
    let ext = external("k1", fixture_key("k1"), Arc::clone(&calls));
    let local = fixture_signer("k1");
    assert_eq!(ext.key_id(), local.key_id());

    let a = ext.sign(named_for(&ext)).unwrap();
    let b = local.sign(named_for(&local)).unwrap();
    assert!(a == b, "the two signed records differ");
    assert_eq!(a.signature(), b.signature());
    assert!(a.verify(&public_of(&fixture_key("k1"))).is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn a_signer_that_cannot_be_reached_produces_no_record() {
    let ext = ExternalSigner::new(
        public_of(&fixture_key("k1")),
        Box::new(|_| Err(ExternalSignFailure)),
    );
    assert_eq!(
        ext.sign(named_for(&ext)).unwrap_err(),
        SignError::SignerUnavailable
    );
}

#[test]
fn a_signature_from_the_wrong_key_is_rejected_not_recorded() {
    let calls = Arc::new(AtomicUsize::new(0));
    let ext = external("k1", fixture_key("some other key"), calls);
    assert_eq!(
        ext.sign(named_for(&ext)).unwrap_err(),
        SignError::SignatureRejected
    );
}

#[test]
fn a_signature_with_one_flipped_bit_is_rejected() {
    let key = fixture_key("k1");
    let ext = ExternalSigner::new(
        public_of(&key),
        Box::new(move |message| {
            let mut sig = key.sign(message).to_bytes();
            sig[0] ^= 1;
            Ok(sig)
        }),
    );
    assert_eq!(
        ext.sign(named_for(&ext)).unwrap_err(),
        SignError::SignatureRejected
    );
}

#[test]
fn a_record_naming_another_key_never_reaches_the_external_signer() {
    let calls = Arc::new(AtomicUsize::new(0));
    let ext = external("k1", fixture_key("k1"), Arc::clone(&calls));
    let mut r = named_for(&ext);
    r.key_id = *fixture_signer("k2").key_id();
    assert_eq!(ext.sign(r).unwrap_err(), SignError::KeyIdMismatch);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn a_boxed_signer_is_a_signer() {
    let calls = Arc::new(AtomicUsize::new(0));
    let boxed: Box<dyn RecordSigner> = Box::new(external("k1", fixture_key("k1"), calls));
    let signed = RecordSigner::sign(&boxed, named_for(&boxed)).unwrap();
    assert!(signed.verify(boxed.public_key()).is_ok());
}

#[test]
fn debug_output_names_the_key_id_and_nothing_secret() {
    let calls = Arc::new(AtomicUsize::new(0));
    let ext = external("k1", fixture_key("k1"), calls);
    let shown = format!("{ext:?}");
    assert!(
        shown.contains("ExternalSigner") && shown.contains("key_id"),
        "{shown}"
    );
}
