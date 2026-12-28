//! Checks the kernel's receipts against SIGNET's log, so a signature that
//! SIGNET never made, or one it made that no receipt accounts for, shows.
//!
//! SIGNET logs, for every signature it makes, the SHA-256 of the bytes it
//! signed and of the signature, never the bytes. The kernel signs
//! `SIGNATURE_DOMAIN || record_hash` for each receipt and keeps the signature.
//! From a receipt both digests can be recomputed and looked up in SIGNET's
//! log.
//!
//! What this shows, and what it does not. It detects: a receipt signed
//! somewhere other than SIGNET (a key in the wrong place, a forged record), a
//! signature SIGNET returned that is not the one recorded, and signatures SIGNET
//! made that no receipt accounts for (a kernel that asked and crashed before
//! writing, or a taken-over caller signing receipts nobody wrote). It does not
//! prevent anything, it does not verify SIGNET's own log chain (run
//! `signet verify-log` first), and whoever can rewrite both files defeats it:
//! that needs checkpoints published beyond either's reach. Several SIGNET
//! entries for the same bytes are retries and are not a finding.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use sha2::{Digest, Sha256};
use stack_receipt::{parse_log, SignedRecord, SIGNATURE_DOMAIN};

/// One signature SIGNET made, as its log records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignetEntry {
    /// The entry's sequence number in SIGNET's log.
    pub seq: u64,
    /// SHA-256 of the bytes signed, lowercase hex.
    pub data_sha256: String,
    /// SHA-256 of the signature, lowercase hex.
    pub signature_sha256: String,
}

/// Something the two logs disagree about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// A receipt whose signature SIGNET's log has no record of. The most serious
    /// finding: the signature came from somewhere else, or the log is cut short.
    ReceiptNotInSignetLog {
        /// The receipt's sequence number in the kernel's log.
        sequence: u64,
    },
    /// SIGNET signed exactly these bytes but its log shows a different
    /// signature than the one in the receipt.
    SignatureDiffers {
        /// The receipt's sequence number.
        sequence: u64,
        /// SIGNET's entry for the same bytes.
        signet_seq: u64,
    },
    /// SIGNET signed bytes that no receipt accounts for. Expected only at the
    /// tail, from a request the kernel made and did not get to write.
    SignatureWithoutReceipt {
        /// SIGNET's log sequence number for the entry.
        signet_seq: u64,
    },
}

/// The result of comparing the two logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciliation {
    /// How many receipts were checked.
    pub receipts: usize,
    /// How many SIGNET signature entries were checked.
    pub signatures: usize,
    /// Every disagreement, receipts first, then unaccounted signatures.
    pub findings: Vec<Finding>,
}

impl Reconciliation {
    /// True when the two logs agree.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Why the logs could not be compared at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReconcileError {
    /// A line of SIGNET's log is not an entry this check understands.
    #[error("SIGNET log line {line}: {why}")]
    BadLine {
        /// One-based line number.
        line: usize,
        /// What is wrong with it.
        why: String,
    },
    /// A file could not be read.
    #[error("could not read {path}: {why}")]
    Read {
        /// The file.
        path: String,
        /// The operating system's reason.
        why: String,
    },
    /// The receipt log is not a valid receipt log.
    #[error("receipt log: {0}")]
    Receipts(String),
}

fn is_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The signature entries for `purpose` in SIGNET's log text, one JSON object
/// per line. Refusals and other purposes are skipped.
///
/// # Errors
/// A line that is not JSON, or a signed entry for `purpose` that lacks a
/// sequence number or a 64-character lowercase hex digest.
pub fn signet_entries(log: &str, purpose: &str) -> Result<Vec<SignetEntry>, ReconcileError> {
    let mut out = Vec::new();
    for (i, line) in log.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let line_no = i + 1;
        let bad = |why: &str| ReconcileError::BadLine {
            line: line_no,
            why: why.to_string(),
        };
        let value: serde_json::Value = serde_json::from_str(line).map_err(|_| bad("not JSON"))?;
        let object = value.as_object().ok_or_else(|| bad("not a JSON object"))?;
        if object.get("outcome").and_then(|v| v.as_str()) != Some("signed")
            || object.get("purpose").and_then(|v| v.as_str()) != Some(purpose)
        {
            continue;
        }
        let seq = object
            .get("seq")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| bad("a signed entry has no sequence number"))?;
        let digest = |name: &str| -> Result<String, ReconcileError> {
            match object.get(name).and_then(|v| v.as_str()) {
                Some(s) if is_digest(s) => Ok(s.to_string()),
                _ => Err(bad(&format!("{name} is not 64 lowercase hex characters"))),
            }
        };
        out.push(SignetEntry {
            seq,
            data_sha256: digest("data_sha256")?,
            signature_sha256: digest("signature_sha256")?,
        });
    }
    Ok(out)
}

fn sha256_hex(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    hex::encode(h.finalize())
}

/// Compares the kernel's receipts with SIGNET's signature entries.
#[must_use]
pub fn reconcile(receipts: &[SignedRecord], entries: &[SignetEntry]) -> Reconciliation {
    let mut by_data: BTreeMap<&str, Vec<&SignetEntry>> = BTreeMap::new();
    for e in entries {
        by_data.entry(e.data_sha256.as_str()).or_default().push(e);
    }
    let mut findings = Vec::new();
    let mut accounted: BTreeSet<&str> = BTreeSet::new();
    for r in receipts {
        let sequence = r.record().sequence;
        let data = sha256_hex(&[SIGNATURE_DOMAIN, r.hash()]);
        let signature = sha256_hex(&[r.signature()]);
        match by_data.get(data.as_str()) {
            None => findings.push(Finding::ReceiptNotInSignetLog { sequence }),
            Some(candidates) => {
                accounted.insert(candidates[0].data_sha256.as_str());
                if !candidates.iter().any(|c| c.signature_sha256 == signature) {
                    findings.push(Finding::SignatureDiffers {
                        sequence,
                        signet_seq: candidates[0].seq,
                    });
                }
            }
        }
    }
    for e in entries {
        if !accounted.contains(e.data_sha256.as_str()) {
            findings.push(Finding::SignatureWithoutReceipt { signet_seq: e.seq });
        }
    }
    Reconciliation {
        receipts: receipts.len(),
        signatures: entries.len(),
        findings,
    }
}

/// Reads both logs from disk and compares them. `signet_log` is SIGNET's
/// active log file; for a rotated log, join the segments in order first.
///
/// # Errors
/// A file that cannot be read, a receipt log that does not parse, or a SIGNET
/// line this check does not understand.
pub fn reconcile_files(
    receipt_log: &Path,
    signet_log: &Path,
    purpose: &str,
) -> Result<Reconciliation, ReconcileError> {
    let read = |p: &Path| {
        std::fs::read(p).map_err(|e| ReconcileError::Read {
            path: p.display().to_string(),
            why: e.to_string(),
        })
    };
    let receipts =
        parse_log(&read(receipt_log)?).map_err(|e| ReconcileError::Receipts(e.to_string()))?;
    let text = String::from_utf8(read(signet_log)?).map_err(|_| ReconcileError::BadLine {
        line: 0,
        why: "the log is not UTF-8".into(),
    })?;
    Ok(reconcile(
        &receipts.records,
        &signet_entries(&text, purpose)?,
    ))
}
