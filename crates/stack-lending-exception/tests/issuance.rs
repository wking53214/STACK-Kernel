//! Issued versus used, on the parts that need no kernel run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use stack_lending_exception::{
    issued_from_record, reconcile_issuance, IssuanceFinding, IssuedSlip, UsedCapability, OPERATION,
};

fn used(id: &str, digest: &str) -> UsedCapability {
    UsedCapability {
        cap_id: id.into(),
        digest_hex: digest.into(),
    }
}
fn issued(id: &str, digest: &str) -> IssuedSlip {
    IssuedSlip {
        cap_id: id.into(),
        digest_hex: digest.into(),
    }
}

#[test]
fn the_record_parser_keeps_only_slips_for_this_operation_and_ignores_other_lines() {
    let text = format!(
        "1 registered approver aabbccdd\n\
         2 issued slip cap-1 digest {d} operation {OPERATION} approvers [aa,bb]\n\
         3 issued slip cap-2 digest {d} operation zts.release approvers [aa,bb]\n\
         4 refused at prepare: unknown operation\n\
         5 issued slip cap-3 digest\n\
         6 issued slip cap-4 digest {d} operation test.echo,{OPERATION} approvers [aa]\n",
        d = "ab".repeat(32)
    );
    let got: Vec<String> = issued_from_record(&text)
        .into_iter()
        .map(|i| i.cap_id)
        .collect();
    assert_eq!(got, vec!["cap-1", "cap-4"]);
}

#[test]
fn using_one_capability_twice_is_an_alarm() {
    let found = reconcile_issuance(&[issued("c", "d1")], &[used("c", "d1"), used("c", "d1")]);
    assert_eq!(
        found,
        vec![IssuanceFinding::UsedMoreThanOnce {
            cap_id: "c".into(),
            times: 2
        }]
    );
    assert!(found[0].is_alarm());
}

#[test]
fn a_slip_issued_and_not_used_is_information_not_an_alarm() {
    let found = reconcile_issuance(&[issued("c", "d1")], &[]);
    assert_eq!(
        found,
        vec![IssuanceFinding::IssuedNotUsed { cap_id: "c".into() }]
    );
    assert!(!found[0].is_alarm());
}

#[test]
fn matching_records_give_no_findings() {
    assert_eq!(
        reconcile_issuance(&[issued("c", "d1")], &[used("c", "d1")]),
        vec![]
    );
}
