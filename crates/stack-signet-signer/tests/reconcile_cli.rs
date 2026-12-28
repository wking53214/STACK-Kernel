//! The `stack-reconcile` command against a real receipt log (the v1 fixture
//! written by the real file log) and SIGNET log lines built the way SIGNET
//! records them: the digest of what was signed and of the signature. The
//! SIGNET lines here are synthesized from the receipts; the shape of a real
//! SIGNET line is held by `real_signet_log.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};
use stack_receipt::{parse_log, SIGNATURE_DOMAIN};

const RECEIPTS: &[u8] = include_bytes!("../../stack-receipt/tests/fixtures/v1_log.bin");
const PURPOSE: &str = "stack-receipt";

fn sha(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    hex::encode(h.finalize())
}

/// One SIGNET log line per receipt, as SIGNET would have written it.
fn signet_lines() -> Vec<String> {
    parse_log(RECEIPTS)
        .unwrap()
        .records
        .iter()
        .enumerate()
        .map(|(i, r)| {
            format!(
                r#"{{"outcome":"signed","purpose":"{PURPOSE}","seq":{i},"data_sha256":"{}","signature_sha256":"{}"}}"#,
                sha(&[SIGNATURE_DOMAIN, r.hash()]),
                sha(&[r.signature()])
            )
        })
        .collect()
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("stack-reconcile-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(receipts: &Path, signet: &[&Path], purpose: &str) -> (Option<i32>, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_stack-reconcile"));
    cmd.arg("--receipt-log").arg(receipts);
    for s in signet {
        cmd.arg("--signet-log").arg(s);
    }
    cmd.args(["--purpose", purpose]);
    let out = cmd.output().unwrap();
    (
        out.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn write(d: &Path, name: &str, text: &str) -> PathBuf {
    let p = d.join(name);
    std::fs::write(&p, text).unwrap();
    p
}

#[test]
fn matching_logs_are_clean_and_exit_zero() {
    let d = dir("clean");
    let r = d.join("receipts.log");
    std::fs::write(&r, RECEIPTS).unwrap();
    let s = write(&d, "signet.log", &(signet_lines().join("\n") + "\n"));
    let (code, out) = run(&r, &[&s], PURPOSE);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("OK: the two logs agree"), "{out}");
}

#[test]
fn a_receipt_signet_never_signed_is_a_finding_and_exits_one() {
    let d = dir("missing");
    let r = d.join("receipts.log");
    std::fs::write(&r, RECEIPTS).unwrap();
    let lines = signet_lines();
    let s = write(
        &d,
        "signet.log",
        &(lines[..lines.len() - 1].join("\n") + "\n"),
    );
    let (code, out) = run(&r, &[&s], PURPOSE);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("FINDING: receipt"), "{out}");
}

#[test]
fn a_different_signature_is_a_finding() {
    let d = dir("differs");
    let r = d.join("receipts.log");
    std::fs::write(&r, RECEIPTS).unwrap();
    let mut lines = signet_lines();
    let good = sha(&[b"other"]);
    let at = lines[0].find("\"signature_sha256\":\"").unwrap() + 20;
    lines[0].replace_range(at..at + 64, &good);
    let s = write(&d, "signet.log", &(lines.join("\n") + "\n"));
    let (code, out) = run(&r, &[&s], PURPOSE);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("different signature"), "{out}");
}

#[test]
fn a_signature_with_no_receipt_alone_exits_three() {
    let d = dir("extra");
    let r = d.join("receipts.log");
    std::fs::write(&r, RECEIPTS).unwrap();
    let mut lines = signet_lines();
    lines.push(format!(
        r#"{{"outcome":"signed","purpose":"{PURPOSE}","seq":99,"data_sha256":"{}","signature_sha256":"{}"}}"#,
        sha(&[b"unaccounted"]),
        sha(&[b"sig"])
    ));
    let s = write(&d, "signet.log", &(lines.join("\n") + "\n"));
    let (code, out) = run(&r, &[&s], PURPOSE);
    assert_eq!(code, Some(3), "{out}");
    assert!(out.contains("NOTE: SIGNET entry 99"), "{out}");
}

#[test]
fn a_rotated_log_is_joined_in_the_order_given_and_another_purpose_is_ignored() {
    let d = dir("rotated");
    let r = d.join("receipts.log");
    std::fs::write(&r, RECEIPTS).unwrap();
    let lines = signet_lines();
    let (a, b) = lines.split_at(2);
    let other = r#"{"outcome":"signed","purpose":"another","seq":7,"data_sha256":"x","signature_sha256":"y"}"#;
    let s1 = write(&d, "seg1.log", &(a.join("\n") + "\n" + other + "\n"));
    let s2 = write(&d, "seg2.log", &b.join("\n")); // no trailing newline on purpose
    let (code, out) = run(&r, &[&s1, &s2], PURPOSE);
    assert_eq!(code, Some(0), "{out}");
}

#[test]
fn bad_arguments_and_unreadable_files_have_their_own_exit_codes() {
    let d = dir("errors");
    let r = d.join("receipts.log");
    std::fs::write(&r, RECEIPTS).unwrap();
    let s = write(&d, "signet.log", "not json\n");
    let bin = env!("CARGO_BIN_EXE_stack-reconcile");
    assert_eq!(Command::new(bin).output().unwrap().status.code(), Some(2));
    assert_eq!(
        Command::new(bin)
            .args(["--receipt-log", "x"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(run(&d.join("missing.log"), &[&s], PURPOSE).0, Some(4));
    assert_eq!(
        run(&r, &[&s], PURPOSE).0,
        Some(4),
        "a SIGNET line that is not JSON"
    );
    let garbage = write(&d, "garbage.log", "xxxx");
    assert_eq!(
        run(&garbage, &[&s], PURPOSE).0,
        Some(4),
        "a receipt log that does not parse"
    );
}
