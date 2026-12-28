//! The exception record: strict fields, a fixed resource shape, and an argument
//! digest that changes if anything the approvers saw changes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use stack_admission::WorkerKind;
use stack_lending_exception::{
    policy_entry, ExceptionError, ExceptionRecord, OPERATION, RESOURCE_PREFIX, WORKER,
};

const APP: &str = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11";
const REASON: &str = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22";

fn record() -> ExceptionRecord {
    ExceptionRecord::new(APP, "REGB-ADVERSE-ACTION-REASON", REASON, "officer-17").unwrap()
}

#[test]
fn the_resource_is_the_prefix_then_the_application_digest() {
    assert_eq!(record().resource(), format!("{RESOURCE_PREFIX}{APP}"));
    assert_eq!(RESOURCE_PREFIX, "/fair-lending/exceptions/");
}

#[test]
fn the_arguments_hold_exactly_the_four_fields() {
    let args = record().args();
    let object = args.as_object().unwrap();
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "application_digest",
            "flag_code",
            "reason_digest",
            "requested_by"
        ]
    );
    assert_eq!(object["application_digest"], APP);
    assert_eq!(object["reason_digest"], REASON);
}

#[test]
fn the_same_record_gives_the_same_canonical_bytes_and_digest() {
    let (a, b) = (record(), record());
    assert_eq!(a.canonical_args().unwrap(), b.canonical_args().unwrap());
    assert_eq!(a.args_digest().unwrap(), b.args_digest().unwrap());
}

#[test]
fn changing_any_one_field_changes_the_digest_a_capability_binds() {
    let base = record().args_digest().unwrap();
    let other_app = "cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33";
    let other_reason = "dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44";
    let changed = [
        ExceptionRecord::new(
            other_app,
            "REGB-ADVERSE-ACTION-REASON",
            REASON,
            "officer-17",
        )
        .unwrap(),
        ExceptionRecord::new(APP, "OTHER-FLAG", REASON, "officer-17").unwrap(),
        ExceptionRecord::new(
            APP,
            "REGB-ADVERSE-ACTION-REASON",
            other_reason,
            "officer-17",
        )
        .unwrap(),
        ExceptionRecord::new(APP, "REGB-ADVERSE-ACTION-REASON", REASON, "officer-18").unwrap(),
    ];
    for record in &changed {
        assert_ne!(record.args_digest().unwrap(), base);
    }
}

#[test]
fn a_digest_must_be_64_lowercase_hex_characters() {
    for bad in [
        "",
        "abc",
        &"A".repeat(64),
        &"g".repeat(64),
        &"a".repeat(63),
        &"a".repeat(65),
    ] {
        assert_eq!(
            ExceptionRecord::new(bad, "F", REASON, "u").unwrap_err(),
            ExceptionError::BadDigest {
                field: "application_digest"
            },
            "{bad:?}"
        );
        assert_eq!(
            ExceptionRecord::new(APP, "F", bad, "u").unwrap_err(),
            ExceptionError::BadDigest {
                field: "reason_digest"
            },
            "{bad:?}"
        );
    }
}

#[test]
fn an_identifier_is_strict_so_it_cannot_carry_a_name_or_an_email_or_break_the_resource() {
    let too_long = "x".repeat(97);
    for bad in [
        "",
        "two words",
        "a@b",
        "a/b",
        "a:b",
        "caf\u{e9}",
        "line\nbreak",
        too_long.as_str(),
    ] {
        assert_eq!(
            ExceptionRecord::new(APP, bad, REASON, "u").unwrap_err(),
            ExceptionError::BadId { field: "flag_code" },
            "{bad:?}"
        );
        assert_eq!(
            ExceptionRecord::new(APP, "F", REASON, bad).unwrap_err(),
            ExceptionError::BadId {
                field: "requested_by"
            },
            "{bad:?}"
        );
    }
    assert!(ExceptionRecord::new(APP, "A.b_c-9", REASON, &"y".repeat(64)).is_ok());
}

#[test]
fn the_operation_maps_to_the_placeholder_worker() {
    assert_eq!(OPERATION, "fair_lending.exception");
    assert_eq!(WORKER, WorkerKind::ReturnBytes);
    assert_eq!(
        policy_entry(),
        (OPERATION.to_owned(), WorkerKind::ReturnBytes)
    );
}

#[test]
fn a_flag_code_may_be_the_lens_check_and_classification_joined_with_a_dot() {
    // The longest real pairing the Reg B lens produces is over 64 bytes, so
    // flag_code allows 96. requested_by keeps its 64 byte limit.
    let real = "statistical_outcome_equity_four_fifths.four_fifths_adverse_impact";
    assert!(real.len() > 64 && real.len() <= 96);
    assert!(ExceptionRecord::new(APP, real, REASON, "u").is_ok());
    assert!(ExceptionRecord::new(APP, &"f".repeat(96), REASON, "u").is_ok());
    assert!(ExceptionRecord::new(APP, &"f".repeat(97), REASON, "u").is_err());
    assert_eq!(
        ExceptionRecord::new(APP, "F", REASON, &"y".repeat(65)).unwrap_err(),
        ExceptionError::BadId {
            field: "requested_by"
        }
    );
}
