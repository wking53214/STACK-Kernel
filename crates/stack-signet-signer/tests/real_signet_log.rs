//! The reconciliation parser against a log written by the REAL SIGNET (the
//! Python program): two signatures for the receipt purpose and one refusal for
//! bytes without the registered label. The digests in it are SHA-256 of the
//! exact bytes asked, so they can be recomputed from this side.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use sha2::{Digest, Sha256};
use stack_signet_signer::{signet_entries, ReconcileError, RECEIPT_LABEL};

const REAL_LOG: &str = include_str!("real_signet_log.jsonl");

fn digest_of(fill: u8) -> String {
    let mut data = RECEIPT_LABEL.as_bytes().to_vec();
    data.extend_from_slice(&[fill; 32]);
    hex::encode(Sha256::digest(&data))
}

#[test]
fn the_real_log_yields_its_two_signatures_and_skips_the_refusal() {
    let entries = signet_entries(REAL_LOG, "stack-receipt").unwrap();
    assert_eq!(
        entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        vec![0, 1]
    );
}

#[test]
fn the_digest_in_the_real_log_is_the_sha256_of_exactly_the_bytes_asked() {
    let entries = signet_entries(REAL_LOG, "stack-receipt").unwrap();
    assert_eq!(entries[0].data_sha256, digest_of(0x11));
    assert_eq!(entries[1].data_sha256, digest_of(0x22));
    assert_eq!(entries[0].signature_sha256.len(), 64);
}

#[test]
fn another_purposes_entries_are_not_ours() {
    assert!(signet_entries(REAL_LOG, "some-other-purpose")
        .unwrap()
        .is_empty());
}

#[test]
fn a_line_that_is_not_json_is_an_error_naming_the_line() {
    let text = format!(
        "{}not json\n",
        REAL_LOG.lines().next().unwrap().to_string() + "\n"
    );
    assert_eq!(
        signet_entries(&text, "stack-receipt").unwrap_err(),
        ReconcileError::BadLine {
            line: 2,
            why: "not JSON".into()
        }
    );
}

#[test]
fn a_signed_entry_with_a_malformed_digest_is_an_error() {
    let line = r#"{"outcome":"signed","purpose":"stack-receipt","seq":0,"data_sha256":"nothex","signature_sha256":""}"#;
    let err = signet_entries(line, "stack-receipt").unwrap_err();
    assert!(
        matches!(err, ReconcileError::BadLine { line: 1, .. }),
        "{err:?}"
    );
}
