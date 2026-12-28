//! Issued versus used: does every capability the kernel used for a lending
//! exception match a slip the issuer recorded as issued?
//!
//! Two sides, two logs. The issuer's record says which slips it signed. The
//! kernel's receipt log says which capabilities it authorized. They should
//! agree. A capability the kernel used that the issuer never recorded is the
//! serious finding: someone signed a slip outside the issuer, or the issuer's
//! record was lost. A slip issued and never used is normal (it expires), and
//! is reported as information.
//!
//! This reads the issuer's record as text (the line the HUMANITY issuer
//! writes: `<ms> issued slip <id> digest <hex> operation <ops> approvers [..]`)
//! and the receipt log after it verifies. Neither side is trusted for the
//! other: the record is only compared, never used to approve anything.

use std::collections::BTreeMap;

use stack_receipt::{parse_log, verify_log_bytes, Event, Expectations, State, TrustedReceiptKeys};

use crate::record::OPERATION;
use crate::verify::NotApproved;

/// A slip the issuer recorded as issued for the lending exception operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedSlip {
    /// The capability id.
    pub cap_id: String,
    /// The slip's digest, lowercase hex.
    pub digest_hex: String,
}

/// A capability the kernel authorized for the lending exception operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsedCapability {
    /// The capability id.
    pub cap_id: String,
    /// The capability's digest, lowercase hex.
    pub digest_hex: String,
}

/// One disagreement between the issuer's record and the kernel's receipts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuanceFinding {
    /// The kernel used a capability the issuer never recorded as issued.
    UsedNotIssued {
        /// The capability id.
        cap_id: String,
    },
    /// The same capability id, but the digests differ: the slip the kernel
    /// used is not the slip the issuer signed.
    DigestDiffers {
        /// The capability id.
        cap_id: String,
    },
    /// The kernel authorized the same capability more than once.
    UsedMoreThanOnce {
        /// The capability id.
        cap_id: String,
        /// How many times.
        times: usize,
    },
    /// The issuer recorded a slip no receipt shows used. Normal when it has
    /// expired or is still waiting; a count to watch, not an alarm.
    IssuedNotUsed {
        /// The capability id.
        cap_id: String,
    },
}

impl IssuanceFinding {
    /// True for the findings that mean something may be wrong, as opposed to
    /// the informational [`IssuanceFinding::IssuedNotUsed`].
    #[must_use]
    pub fn is_alarm(&self) -> bool {
        !matches!(self, Self::IssuedNotUsed { .. })
    }
}

/// Reads the slips the issuer recorded as issued for this operation. Lines of
/// other shapes, and slips for other operations, are ignored.
#[must_use]
pub fn issued_from_record(record: &str) -> Vec<IssuedSlip> {
    let mut out = Vec::new();
    for line in record.lines() {
        let mut parts = line.split_whitespace();
        let _ts = parts.next();
        if parts.next() != Some("issued") || parts.next() != Some("slip") {
            continue;
        }
        let (Some(cap_id), Some("digest"), Some(digest), Some("operation"), Some(ops)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        if ops.split(',').any(|o| o == OPERATION) {
            out.push(IssuedSlip {
                cap_id: cap_id.to_owned(),
                digest_hex: digest.to_owned(),
            });
        }
    }
    out
}

/// Reads every capability the kernel authorized for this operation from a
/// receipt log, after the log verifies cleanly.
///
/// # Errors
/// [`NotApproved`] when the log does not verify or cannot be read.
pub fn used_from_receipts(
    receipt_log: &[u8],
    trusted: &TrustedReceiptKeys,
    expectations: &Expectations<'_>,
) -> Result<Vec<UsedCapability>, NotApproved> {
    let verified = verify_log_bytes(receipt_log, trusted, expectations);
    if !matches!(
        verified.state,
        State::Verified | State::VerifiedWithLimitations
    ) {
        return Err(NotApproved::LogNotVerified(format!("{:?}", verified.state)));
    }
    if !verified.findings.is_empty() {
        return Err(NotApproved::Findings(verified.findings.len()));
    }
    let parsed = parse_log(receipt_log).map_err(|e| NotApproved::Unreadable(e.to_string()))?;
    let lending: Vec<_> = parsed
        .records
        .iter()
        .filter_map(|r| match &r.record().event {
            Event::Attempted(a) if a.action.operation == OPERATION => Some(r.record().execution_id),
            _ => None,
        })
        .collect();
    let mut out = Vec::new();
    for r in &parsed.records {
        if let Event::Authorized(a) = &r.record().event {
            if lending.contains(&r.record().execution_id) {
                out.push(UsedCapability {
                    cap_id: a.capability.cap_id.clone(),
                    digest_hex: a.capability.cap_digest.to_hex(),
                });
            }
        }
    }
    Ok(out)
}

/// Compares the issuer's record with the capabilities the kernel used.
#[must_use]
pub fn reconcile_issuance(issued: &[IssuedSlip], used: &[UsedCapability]) -> Vec<IssuanceFinding> {
    let mut findings = Vec::new();
    let by_id: BTreeMap<&str, &IssuedSlip> =
        issued.iter().map(|i| (i.cap_id.as_str(), i)).collect();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for u in used {
        *counts.entry(u.cap_id.as_str()).or_insert(0) += 1;
    }
    for (id, times) in &counts {
        match by_id.get(id) {
            None => findings.push(IssuanceFinding::UsedNotIssued {
                cap_id: (*id).to_owned(),
            }),
            Some(i) => {
                if used
                    .iter()
                    .any(|u| u.cap_id == *id && u.digest_hex != i.digest_hex)
                {
                    findings.push(IssuanceFinding::DigestDiffers {
                        cap_id: (*id).to_owned(),
                    });
                }
            }
        }
        if *times > 1 {
            findings.push(IssuanceFinding::UsedMoreThanOnce {
                cap_id: (*id).to_owned(),
                times: *times,
            });
        }
    }
    for i in issued {
        if !counts.contains_key(i.cap_id.as_str()) {
            findings.push(IssuanceFinding::IssuedNotUsed {
                cap_id: i.cap_id.clone(),
            });
        }
    }
    findings
}
