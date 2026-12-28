//! `stack-reconcile`: checks the kernel's receipt log against SIGNET's own
//! signature log, so a receipt SIGNET never signed, a different signature, or
//! a signature no receipt accounts for shows. It is a command-line wrapper over
//! `stack_signet_signer::reconcile`; the comparison itself is unchanged.
//!
//! ```text
//! stack-reconcile --receipt-log receipts.log --signet-log signet.log --purpose stack-receipt
//! stack-reconcile --receipt-log receipts.log --signet-log seg1 --signet-log seg2 --purpose stack-receipt
//! ```
//!
//! Repeat `--signet-log` for a rotated SIGNET log, oldest segment first.
//!
//! Exit codes: 0 the logs agree; 1 a receipt SIGNET has no record of, or a
//! signature that differs from SIGNET's entry; 3 only signatures with no
//! receipt (expected at the tail, from a request the kernel made and did not
//! get to write; look at them); 2 bad arguments; 4 a file could not be read or
//! understood.
//!
//! What it does not do: it does not verify SIGNET's own log chain (run
//! `signet verify-log` first), it does not verify the receipts' signatures
//! (run the receipt verifier), it is a check you run and not a monitor, and
//! whoever can rewrite both files defeats it. Publish checkpoints beyond
//! either's reach.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use stack_receipt::parse_log;
use stack_signet_signer::{reconcile, signet_entries, Finding};

const USAGE: &str = "usage: stack-reconcile --receipt-log RECEIPT_LOG --signet-log SIGNET_LOG [--signet-log SIGNET_LOG ...] --purpose PURPOSE";

fn parse(args: &[OsString]) -> Option<(PathBuf, Vec<PathBuf>, String)> {
    let (mut receipt, mut signet, mut purpose) = (None, Vec::new(), None);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it.next()?;
        match flag.to_str()? {
            "--receipt-log" if receipt.is_none() => receipt = Some(PathBuf::from(value)),
            "--signet-log" => signet.push(PathBuf::from(value)),
            "--purpose" if purpose.is_none() => purpose = Some(value.to_str()?.to_owned()),
            _ => return None,
        }
    }
    if signet.is_empty() {
        return None;
    }
    Some((receipt?, signet, purpose?))
}

fn main() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().skip(1).collect();
    let Some((receipt_log, signet_logs, purpose)) = parse(&argv) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let fail = |what: String| {
        eprintln!("{what}");
        ExitCode::from(4)
    };
    let receipt_bytes = match std::fs::read(&receipt_log) {
        Ok(b) => b,
        Err(e) => return fail(format!("could not read the receipt log: {}", e.kind())),
    };
    let parsed = match parse_log(&receipt_bytes) {
        Ok(p) => p,
        Err(e) => return fail(format!("receipt log: {e}")),
    };
    let mut text = String::new();
    for path in &signet_logs {
        match std::fs::read(path).map(String::from_utf8) {
            Ok(Ok(t)) => {
                text.push_str(&t);
                if !text.ends_with('\n') {
                    text.push('\n');
                }
            }
            Ok(Err(_)) => return fail("a SIGNET log is not UTF-8".to_owned()),
            Err(e) => return fail(format!("could not read a SIGNET log: {}", e.kind())),
        }
    }
    let entries = match signet_entries(&text, &purpose) {
        Ok(e) => e,
        Err(e) => return fail(e.to_string()),
    };
    let result = reconcile(&parsed.records, &entries);
    println!(
        "receipts {}, SIGNET signatures {}",
        result.receipts, result.signatures
    );
    let mut serious = false;
    for finding in &result.findings {
        match finding {
            Finding::ReceiptNotInSignetLog { sequence } => {
                serious = true;
                println!("FINDING: receipt {sequence} has no record in SIGNET's log");
            }
            Finding::SignatureDiffers {
                sequence,
                signet_seq,
            } => {
                serious = true;
                println!("FINDING: receipt {sequence} carries a different signature than SIGNET's entry {signet_seq}");
            }
            Finding::SignatureWithoutReceipt { signet_seq } => {
                println!(
                    "NOTE: SIGNET entry {signet_seq} has no receipt (expected only at the tail)"
                );
            }
        }
    }
    if result.is_clean() {
        println!("OK: the two logs agree");
        ExitCode::SUCCESS
    } else if serious {
        ExitCode::from(1)
    } else {
        ExitCode::from(3)
    }
}
