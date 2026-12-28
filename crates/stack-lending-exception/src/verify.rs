//! The check a lender runs on a receipt before applying an override.

use stack_receipt::{
    parse_log, verify_log_bytes, Digest32, Event, ExecutionId, Expectations, OutcomeKind, State,
    TrustedReceiptKeys,
};

use crate::record::{ExceptionError, ExceptionRecord, OPERATION};

/// What a receipt shows about the capability that authorized the exception.
/// The approvers are not here: they are recorded by the issuer and by SIGNET,
/// and are joined to this receipt through the capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approved {
    /// The execution that recorded this exception.
    pub execution_id: ExecutionId,
    /// The capability's id.
    pub cap_id: String,
    /// The capability's digest.
    pub cap_digest: Digest32,
    /// The issuer named in the capability.
    pub issuer_id: String,
    /// The digest of the issuer key the kernel trusted for it.
    pub issuer_key_id: Digest32,
    /// When the kernel authorized it, in Unix milliseconds.
    pub authorized_at_ms: u64,
}

/// Why a receipt does not show this exception as approved and recorded. Any of
/// these means: do not apply the override on the strength of this receipt.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotApproved {
    /// The record cannot be put in canonical form.
    #[error("{0}")]
    Record(#[from] ExceptionError),
    /// The receipt log does not parse.
    #[error("the receipt log does not parse: {0}")]
    Unreadable(String),
    /// The log did not verify against the keys and expectations the lender holds.
    #[error("the receipt log did not verify (state {0})")]
    LogNotVerified(String),
    /// The log verified but carries findings, which this check does not accept.
    #[error("the receipt log carries {0} finding(s)")]
    Findings(usize),
    /// No receipt shows this exact exception record being attempted.
    #[error("no receipt shows this exact exception being run")]
    NotFound,
    /// The exception was attempted, but no attempt completed cleanly.
    #[error("the exception was attempted but did not complete cleanly")]
    NotCompleted,
    /// An attempt completed but its authorization record is missing.
    #[error("an attempt completed without an authorization record")]
    NoAuthorization,
}

/// Checks `receipt_log` for `expected`, and returns what it shows about the
/// authorizing capability, or why it cannot be relied on.
///
/// The log is verified against `trusted` and `expectations`, which the lender
/// builds itself from keys it holds and the kernel and audience it expects.
/// Nothing the log or its producer says is trusted for that. The execution must
/// match the operation, the resource and the SHA-256 of the canonical
/// arguments of `expected`, and must have completed cleanly.
///
/// A receipt proves the kernel admitted this exact record under a capability
/// its issuer signed. It does not prove the override was applied, that the
/// reasons are true, or who approved: see `docs/lending-first-operation.md`.
///
/// If several receipts show the same record completed, the first is returned.
///
/// # Errors
/// [`NotApproved`], in every case where the receipt cannot be relied on.
pub fn verify_exception(
    receipt_log: &[u8],
    trusted: &TrustedReceiptKeys,
    expectations: &Expectations<'_>,
    expected: &ExceptionRecord,
) -> Result<Approved, NotApproved> {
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

    let digest = Digest32::from_bytes(expected.args_digest()?);
    let resource = expected.resource();
    let mut attempted: Vec<ExecutionId> = Vec::new();
    for r in &parsed.records {
        if let Event::Attempted(a) = &r.record().event {
            if a.action.operation == OPERATION
                && a.action.resource == resource
                && a.action.argument_digest == digest
            {
                attempted.push(r.record().execution_id);
            }
        }
    }
    if attempted.is_empty() {
        return Err(NotApproved::NotFound);
    }

    for id in attempted {
        let completed = verified.executions.iter().any(|v| {
            v.execution.execution_id == id && v.execution.outcome == Some(OutcomeKind::Completed)
        });
        if !completed || verified.unknown_outcomes.contains(&id) {
            continue;
        }
        for r in &parsed.records {
            if r.record().execution_id != id {
                continue;
            }
            if let Event::Authorized(a) = &r.record().event {
                let c = &a.capability;
                return Ok(Approved {
                    execution_id: id,
                    cap_id: c.cap_id.clone(),
                    cap_digest: c.cap_digest,
                    issuer_id: c.issuer_id.clone(),
                    issuer_key_id: c.issuer_key_id,
                    authorized_at_ms: c.authorized_at_ms,
                });
            }
        }
        return Err(NotApproved::NoAuthorization);
    }
    Err(NotApproved::NotCompleted)
}
