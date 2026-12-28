//! The receipt verifier, held to CNS's own receipts.
//!
//! `fixtures/cns-decision-receipt-vectors.json` is a copy of CNS's `contracts/decision-receipt-vectors.json`: receipts in
//! the format `CnsReceiptVerifier` reads, computed from the format description with Python's `cryptography` package,
//! independently of this crate and of CNS's producer (`cns_composition.decision_receipt`, which reproduces the same
//! bytes in CNS's own tests). This test rebuilds every signed region from its fields, requires the exact wire bytes,
//! and requires the verifier to accept each receipt under the vectors' public key and to refuse it when anything in it
//! changes. So CNS's producer and this verifier are held to one file.
//!
//! When CNS changes the file, copy it over this one and make this test pass again. The key is a TEST FIXTURE derived
//! from a public label, not a production key.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{public_key, DAY, HOUR};
use serde_json::Value;
use stack_authority::{Digest32, KeyId, ManualClock, PublicKey};
use stack_issuer::{
    AttesterKey, CnsReceiptVerifier, ReceiptError, ReceiptFields, RECEIPT_DOMAIN, RECEIPT_LEN,
};

/// Exact size of the vendored file. A fixture that lost entries fails here, not by checking less.
const VECTOR_COUNT: usize = 2;

fn load() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/cns-decision-receipt-vectors.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes<const N: usize>(v: &Value, field: &str) -> [u8; N] {
    hex::decode(v[field].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn fields(v: &Value) -> ReceiptFields {
    ReceiptFields {
        key_id: KeyId::from_bytes(bytes(v, "key_id")),
        subject_digest: Digest32::from_bytes(bytes(v, "subject_digest")),
        decision_root: Digest32::from_bytes(bytes(v, "decision_root")),
        issued_at_ms: v["issued_at_ms"].as_u64().unwrap(),
        expires_at_ms: v["expires_at_ms"].as_u64().unwrap(),
        nonce: bytes(v, "nonce"),
    }
}

fn vectors(file: &Value) -> &Vec<Value> {
    let list = file["vectors"].as_array().unwrap();
    assert_eq!(
        list.len(),
        VECTOR_COUNT,
        "the vectors file holds {} receipts",
        list.len()
    );
    list
}

/// A verifier pinning the vectors' key, at a moment inside `v`'s life, allowing that life.
fn verifier_for(file: &Value, v: &Value) -> CnsReceiptVerifier {
    let key = PublicKey::from_bytes(bytes(&file["key"], "public_key")).unwrap();
    let issued = v["issued_at_ms"].as_u64().unwrap();
    let life = v["expires_at_ms"].as_u64().unwrap() - issued;
    CnsReceiptVerifier::new(
        vec![AttesterKey {
            key,
            not_before_ms: issued - HOUR,
            not_after_ms: issued + DAY,
        }],
        life,
        5_000,
        Box::new(ManualClock::new(issued + 1)),
    )
    .unwrap()
}

#[test]
fn the_file_is_the_format_this_crate_reads() {
    let file = load();
    assert_eq!(file["schema"].as_str(), Some("decision-receipt-vectors/1"));
    assert_eq!(
        file["domain"]
            .as_str()
            .unwrap()
            .replace("\\n", "\n")
            .as_bytes(),
        RECEIPT_DOMAIN
    );
    // The vectors' key is this crate's own test fixture key, derived from the same public label.
    assert_eq!(file["key"]["label"].as_str(), Some("cns-attester"));
    assert_eq!(
        hex::decode(file["key"]["public_key"].as_str().unwrap()).unwrap(),
        public_key("cns-attester").as_bytes()
    );
}

#[test]
fn every_signed_region_and_wire_form_is_reproduced_from_its_fields() {
    let file = load();
    for v in vectors(&file) {
        let name = v["name"].as_str().unwrap();
        let f = fields(v);
        assert_eq!(
            f.key_id,
            public_key("cns-attester").key_id(),
            "{name}: key id is the id of the vectors' key"
        );
        assert_eq!(
            hex::encode(f.signed_bytes()),
            v["signed_region"].as_str().unwrap(),
            "{name}: signed region"
        );
        let wire = hex::decode(v["wire"].as_str().unwrap()).unwrap();
        assert_eq!(wire.len(), RECEIPT_LEN, "{name}: length");
        let signature: [u8; 64] = wire[RECEIPT_LEN - 64..].try_into().unwrap();
        assert_eq!(f.encode(&signature), wire, "{name}: wire form");
    }
}

#[test]
fn every_receipt_is_accepted_under_the_vectors_key() {
    let file = load();
    for v in vectors(&file) {
        let f = fields(v);
        let wire = hex::decode(v["wire"].as_str().unwrap()).unwrap();
        verifier_for(&file, v)
            .check(&f.subject_digest, &f.decision_root, &wire)
            .unwrap_or_else(|e| panic!("{}: {e}", v["name"].as_str().unwrap()));
    }
}

#[test]
fn every_receipt_is_refused_when_any_bit_of_it_changes() {
    let file = load();
    for v in vectors(&file) {
        let f = fields(v);
        let verifier = verifier_for(&file, v);
        let wire = hex::decode(v["wire"].as_str().unwrap()).unwrap();
        for byte in 0..wire.len() {
            for bit in 0..8 {
                let mut t = wire.clone();
                t[byte] ^= 1 << bit;
                assert!(
                    verifier
                        .check(&f.subject_digest, &f.decision_root, &t)
                        .is_err(),
                    "{}: byte {byte} bit {bit} changed and the receipt still verified",
                    v["name"].as_str().unwrap()
                );
            }
        }
    }
}

#[test]
fn every_receipt_is_refused_for_another_subject_or_decision() {
    let file = load();
    for v in vectors(&file) {
        let f = fields(v);
        let verifier = verifier_for(&file, v);
        let wire = hex::decode(v["wire"].as_str().unwrap()).unwrap();
        let other = Digest32::from_bytes([0x5a; 32]);
        assert_eq!(
            verifier.check(&other, &f.decision_root, &wire),
            Err(ReceiptError::SubjectMismatch)
        );
        assert_eq!(
            verifier.check(&f.subject_digest, &other, &wire),
            Err(ReceiptError::RootMismatch)
        );
    }
}
