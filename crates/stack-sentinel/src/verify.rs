//! The chain walk and the offline verifier.
//!
//! Reproduces `twin_custody.deep_verify_row`, `twin_custody.verify_rows`
//! and `tools/verify_receipts.py` (`load_export`, `verify`, `main`).

use std::time::Instant;

use crate::anchor::{anchor_summary, check_anchor_file_with, read_anchor_file, AnchorFile};
use crate::attest::{keyed_work_bytes, verify_seed, verify_signature, AttestationStatus, KeySet};
use crate::canonical::{
    canonical_form_ref, content_prehash_ref, ledger_hash_ref, sha256_hex, Sha256Sink,
    ATTESTATION_POLICY_RECORD_KIND, SIGNATURE_FIELD,
};
use crate::cns::subject_digest;
use crate::config::VerifierConfig;
use crate::error::VerifyError;
use crate::pyjson::{parse_object_keeping, write_value, Object, Separators, Value};
use crate::scope::{column_scope, limitations, ScopedReport};
use crate::telemetry;
use crate::verdict::{Finding, GateOutcome, Reason, Report};

/// `verify_receipts.EXPORT_FORMAT`.
pub const EXPORT_FORMAT: &str = "sentinel_os.ledger_export.v1";

/// The literal `previous_hash` of the first row.
pub const GENESIS: &str = "genesis";

/// One exported row: its integer `id` and every shipped column.
#[derive(Debug, Clone, PartialEq)]
pub struct LedgerRow {
    /// The row's `id` column.
    pub id: i64,
    /// Every column in the export, `id` included.
    pub columns: Object,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_hex16(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A stored value, described for a report or a log without copying raw
/// input: a full 64-hex hash, a 16-hex key fingerprint and the literal
/// `genesis` are shown as they are (none can carry anything else); any
/// other value is shown as its type, length and full SHA-256. The hash is
/// computed by streaming, so describing a large value copies nothing.
pub fn describe(v: Option<&Value>) -> String {
    match v {
        None => "an absent value".to_owned(),
        Some(Value::Null) => "null".to_owned(),
        Some(Value::Str(s)) => describe_str(s),
        Some(other) => {
            let mut sink = Sha256Sink::default();
            write_value(&mut sink, other, Separators::Python);
            let len = sink.len;
            format!(
                "a {} of {} bytes with sha256 {}",
                other.type_name(),
                len,
                sink.hex()
            )
        }
    }
}

/// [`describe`] of a string.
pub fn describe_str(s: &str) -> String {
    if is_hex64(s) || is_hex16(s) || s == GENESIS {
        s.to_owned()
    } else {
        format!(
            "a str of {} bytes with sha256 {}",
            s.len(),
            sha256_hex(s.as_bytes())
        )
    }
}

const NULL: Value = Value::Null;

fn get<'a>(row: &'a Object, col: &str) -> &'a Value {
    row.get(col).unwrap_or(&NULL)
}

/// `twin_custody.deep_verify_row(row, keys)` with the default
/// [`VerifierConfig`] (see [`deep_verify_row_with`]).
pub fn deep_verify_row(row: &LedgerRow, keys: &KeySet) -> Result<(), (Reason, String)> {
    deep_verify_row_with(row, keys, &VerifierConfig::default())
}

/// `twin_custody.deep_verify_row(row, keys)`: `Ok` when the row's hash, its
/// subject binding, its gate record, any seed and any signature hold. Checks
/// run in the Python order, so the finding names the attack rather than its
/// consequence: hash, then subject binding, then gate record, then seed,
/// then signature.
///
/// One departure from `twin_custody`: a signature valid only under a
/// retired key is `signature_retired_key` unless
/// `config.accept_retired_key_signatures` is set (see [`VerifierConfig`]).
pub fn deep_verify_row_with(
    row: &LedgerRow,
    keys: &KeySet,
    config: &VerifierConfig,
) -> Result<(), (Reason, String)> {
    let canonical = verify_row_content(row)?;
    verify_gate_record(&row.columns)?;
    verify_row_keyed(row, &canonical, keys, config)
}

/// The checks of [`deep_verify_row_with`] that need no key: the canonical
/// form, the row hash and the subject binding. Their answer depends on the
/// export alone.
fn verify_row_content(row: &LedgerRow) -> Result<crate::canonical::CanonRef<'_>, (Reason, String)> {
    let cols = &row.columns;
    let canonical = canonical_form_ref(cols)
        .map_err(|e| (Reason::RecomputeFailed, format!("recompute failed: {e}")))?;
    let recomputed = ledger_hash_ref(&canonical);
    let stored = cols.get("current_hash");
    if stored.and_then(Value::as_str) != Some(recomputed.as_str()) {
        return Err((
            Reason::HashMismatch,
            format!(
                "hash mismatch: recomputed {recomputed} but the row stores {}",
                describe(stored)
            ),
        ));
    }

    let stored_digest = cols.get("subject_digest");
    if stored_digest.is_some_and(Value::is_truthy) {
        let empty = Value::Object(Object::new());
        let input = cols
            .get("input_data")
            .filter(|v| v.is_truthy())
            .unwrap_or(&empty);
        match subject_digest(input) {
            Err(e) => {
                return Err((
                    Reason::SubjectNotEncodable,
                    format!("stored input_data is not canonically encodable ({e})"),
                ))
            }
            Ok(expected) => {
                if stored_digest.and_then(Value::as_str) != Some(expected.as_str()) {
                    return Err((
                        Reason::SubjectDigestMismatch,
                        format!(
                            "subject_digest {} was not issued for this row's input_data (recomputed {expected})",
                            describe(stored_digest)
                        ),
                    ));
                }
            }
        }
    }
    Ok(canonical)
}

/// `cns.gate.GatePosition.OMEGA.value`: a cassette judges produced input.
const GATE_POSITION_OMEGA: &str = "omega";

/// `canonical_fields.gate_outcome_of(output)`: the CNS outcome a decision
/// output declares. `"approved"` is read first and `"safe"` second, and only
/// a literal `true` passes (`is True`, never truthiness). An output that
/// declares neither passes nothing.
fn gate_outcome_of(output: &Object) -> &'static str {
    for key in ["approved", "safe"] {
        if let Some(v) = output.get(key) {
            return if *v == Value::Bool(true) {
                "pass"
            } else {
                "terminal_breach"
            };
        }
    }
    "terminal_breach"
}

/// A JSON number as Python sees it for `==`: bool is an int.
enum PyNum<'a> {
    Small(i64),
    Big(&'a crate::pyjson::PyInt),
    Float(f64),
}

fn py_num(v: &Value) -> Option<PyNum<'_>> {
    match v {
        Value::Bool(b) => Some(PyNum::Small(i64::from(*b))),
        Value::Int(i) => Some(i.to_i64().map_or(PyNum::Big(i), PyNum::Small)),
        Value::Float(f) => Some(PyNum::Float(*f)),
        _ => None,
    }
}

/// Exact `int == float`, as Python compares them (no rounding of the int).
fn small_eq_float(i: i64, f: f64) -> bool {
    // 2**63 as f64; every finite integral f64 in [-2**63, 2**63) converts exactly.
    const LIMIT: f64 = 9_223_372_036_854_775_808.0;
    f.is_finite() && f.fract() == 0.0 && (-LIMIT..LIMIT).contains(&f) && f as i64 == i
}

/// Python `==` between two values nested in containers parsed from one
/// export, or `None` when this verifier cannot decide it exactly (an integer
/// outside `i64` against a float). Every caller treats `None` as the answer
/// that fails closed.
///
/// Nested is the only case that arises (the gate record is compared as a
/// whole mapping), and Python compares container items by identity first:
/// `json.load` hands every `NaN` in a file the same object, so two NaNs are
/// equal here although a bare `nan == nan` is False.
fn py_eq(a: &Value, b: &Value) -> Option<bool> {
    fn all(items: impl Iterator<Item = Option<bool>>) -> Option<bool> {
        let mut unsure = false;
        for item in items {
            match item {
                Some(false) => return Some(false),
                None => unsure = true,
                Some(true) => {}
            }
        }
        if unsure {
            None
        } else {
            Some(true)
        }
    }
    match (a, b) {
        (Value::Null, Value::Null) => Some(true),
        (Value::Str(x), Value::Str(y)) => Some(x == y),
        (Value::Array(x), Value::Array(y)) => {
            if x.len() != y.len() {
                return Some(false);
            }
            all(x.iter().zip(y).map(|(p, q)| py_eq(p, q)))
        }
        (Value::Object(x), Value::Object(y)) => {
            if x.len() != y.len() || !x.keys().all(|k| y.contains_key(k)) {
                return Some(false);
            }
            all(x.iter().map(|(k, p)| y.get(k).and_then(|q| py_eq(p, q))))
        }
        _ => match (py_num(a), py_num(b)) {
            (Some(x), Some(y)) => match (x, y) {
                (PyNum::Small(x), PyNum::Small(y)) => Some(x == y),
                (PyNum::Float(x), PyNum::Float(y)) => Some(x == y || (x.is_nan() && y.is_nan())),
                (PyNum::Small(i), PyNum::Float(f)) | (PyNum::Float(f), PyNum::Small(i)) => {
                    Some(small_eq_float(i, f))
                }
                (PyNum::Big(x), PyNum::Big(y)) => Some(x == y),
                // A Big is outside i64 by construction, so it never equals a Small.
                (PyNum::Big(_), PyNum::Small(_)) | (PyNum::Small(_), PyNum::Big(_)) => Some(false),
                (PyNum::Big(_), PyNum::Float(_)) | (PyNum::Float(_), PyNum::Big(_)) => None,
            },
            // Any other pair of different types (str, None, list, dict
            // against something else) is unequal in Python.
            _ => Some(false),
        },
    }
}

fn is_decision(cols: &Object) -> bool {
    cols.get("record_kind").and_then(Value::as_str) == Some("governance_decision")
}

/// Whether a decision carries both halves of its binding: a truthy
/// `subject_digest` and an output mapping holding a `"gate"` key.
fn decision_is_bound(cols: &Object) -> bool {
    get(cols, "subject_digest").is_truthy()
        && cols
            .get("decision_output")
            .and_then(Value::as_object)
            .is_some_and(|o| o.contains_key("gate"))
}

/// `twin_custody.verify_gate_record(row)`, re-derived here from the CNS
/// rule, not by calling the Python. A `governance_decision` whose output
/// holds a `"gate"` key must hold exactly the record the writer stamps:
/// `{"name": cassette_version, "position": "omega", "outcome":
/// gate_outcome_of(output)}`, compared with Python `==`. On a row with no
/// `subject_digest`, the writer's own record is refused
/// (`gate_without_subject_digest`) and anything else is a legacy caller's
/// key, not judged. Undecidable comparisons fail closed both ways.
fn verify_gate_record(cols: &Object) -> Result<(), (Reason, String)> {
    if !is_decision(cols) {
        return Ok(());
    }
    let Some(output) = cols.get("decision_output").and_then(Value::as_object) else {
        return Ok(());
    };
    let Some(gate) = output.get("gate") else {
        return Ok(());
    };
    let name = get(cols, "cassette_version");
    let outcome = gate_outcome_of(output);
    let mut expected = Object::new();
    expected.insert("name".to_owned(), name.clone());
    expected.insert(
        "position".to_owned(),
        Value::Str(GATE_POSITION_OMEGA.to_owned()),
    );
    expected.insert("outcome".to_owned(), Value::Str(outcome.to_owned()));
    let matches = py_eq(gate, &Value::Object(expected));
    if !get(cols, "subject_digest").is_truthy() {
        return match matches {
            Some(false) => Ok(()),
            _ => Err((
                Reason::GateWithoutSubjectDigest,
                "the decision carries the writer's gate record but no subject_digest; the writer stamps both \
                 or neither"
                    .to_owned(),
            )),
        };
    }
    match matches {
        Some(true) => Ok(()),
        _ => Err((
            Reason::GateRecordMismatch,
            format!(
                "gate record ({}) is not the verdict this decision amounts to (name {}, position {}, outcome {})",
                describe(Some(gate)),
                describe(Some(name)),
                GATE_POSITION_OMEGA,
                outcome
            ),
        )),
    }
}

/// The keyed checks of [`deep_verify_row_with`]: the seed, then the
/// signature.
fn verify_row_keyed(
    row: &LedgerRow,
    canonical: &crate::canonical::CanonRef<'_>,
    keys: &KeySet,
    config: &VerifierConfig,
) -> Result<(), (Reason, String)> {
    let cols = &row.columns;
    match verify_seed(cols, keys) {
        AttestationStatus::Absent | AttestationStatus::Ok => {}
        AttestationStatus::RetiredKey => {
            return Err((
                Reason::SeedRetiredKey,
                "shuffle_seed re-derives only under a retired key".to_owned(),
            ))
        }
        AttestationStatus::Unverifiable => {
            return Err((
                Reason::SeedUnverifiable,
                "the row carries a shuffle_seed but no attestation key is held to re-derive it".to_owned(),
            ))
        }
        _ => {
            return Err((
                Reason::SeedNotDerived,
                "shuffle_seed does not re-derive from the previous hash and record kind under any held key: \
                 the order was not fixed by the server"
                    .to_owned(),
            ))
        }
    }

    if cols.get(SIGNATURE_FIELD).is_some_and(Value::is_truthy) {
        let check = verify_signature(cols, keys, &content_prehash_ref(canonical));
        let named = check.named_fingerprint;
        match check.status {
            AttestationStatus::Invalid => {
                let under =
                    named.map_or_else(|| "any held key".to_owned(), |fp| format!("key {fp}"));
                return Err((
                    Reason::SignatureInvalid,
                    format!(
                        "attestation invalid: signature does not match a fresh HMAC under {under}"
                    ),
                ));
            }
            AttestationStatus::UnknownKey => {
                let fp = named.unwrap_or_else(|| "an unnamed key".to_owned());
                return Err((
                    Reason::SignatureUnknownKey,
                    format!("signed by key {fp}, which this verifier holds as neither a trusted nor a retired key"),
                ));
            }
            AttestationStatus::RetiredKey if !config.accept_retired_key_signatures => {
                let under = named.map_or_else(|| "a held key".to_owned(), |fp| format!("key {fp}"));
                return Err((
                    Reason::SignatureRetiredKey,
                    format!("signature is valid only under {under}, which the auditor has retired"),
                ));
            }
            AttestationStatus::Unverifiable => {
                return Err((
                    Reason::SignatureUnverifiable,
                    "signature present but no key is held to check it".to_owned(),
                ))
            }
            _ => {}
        }
    }
    Ok(())
}

/// Result of walking a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainWalk {
    /// The first failing row, or `None` when every row holds.
    pub finding: Option<Finding>,
    /// When the first finding is only RETRY, the first later row that fails
    /// with TERMINAL_BREACH, if any (see [`Report::escalation`]).
    pub escalation: Option<Finding>,
    /// Rows examined, including the failing ones.
    pub rows_checked: usize,
}

/// The first attestation_policy marker passed so far: its row id and the
/// key fingerprint it enforces.
struct Policy<'a> {
    since: i64,
    key_fingerprint: Option<&'a str>,
}

impl Policy<'_> {
    /// Whether the verifier holds, as trusted, the key this policy enforces.
    fn enforced_key_held(&self, keys: &KeySet) -> bool {
        self.key_fingerprint
            .is_some_and(|fp| keys.trusted_key(fp).is_some())
    }
}

/// How much of a row [`check_row`] judges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checks {
    /// Every check, in the Python order.
    All,
    /// Only the checks whose answer depends on the export alone: the link,
    /// the hash, the subject binding, the gate record, the binding cutover
    /// and an unsigned claim after the policy marker. Used after a RETRY finding when the verifier does not hold
    /// the enforced key, because then a seed or legacy signature that fails
    /// under the held keys may only mean the auditor holds the wrong key.
    ExportOnly,
}

/// Position of the first row that shows the receipts layer had begun: an
/// `attestation_policy` marker, or a `governance_decision` carrying a
/// `subject_digest` (see `VerifierConfig::require_subject_digest`).
pub(crate) fn receipts_boundary(rows: &[LedgerRow]) -> Option<usize> {
    rows.iter().position(|r| {
        let kind = r.columns.get("record_kind").and_then(Value::as_str);
        kind == Some(ATTESTATION_POLICY_RECORD_KIND)
            || (kind == Some("governance_decision")
                && get(&r.columns, "subject_digest").is_truthy())
    })
}

/// Whether the row is a `governance_decision` with no `subject_digest`.
pub(crate) fn decision_without_digest(row: &LedgerRow) -> bool {
    row.columns.get("record_kind").and_then(Value::as_str) == Some("governance_decision")
        && !get(&row.columns, "subject_digest").is_truthy()
}

#[allow(clippy::too_many_arguments)]
fn check_row(
    row: &LedgerRow,
    prev: &Value,
    policy: Option<&Policy<'_>>,
    keys: &KeySet,
    config: &VerifierConfig,
    checks: Checks,
    digest_required: bool,
    bound_from: Option<i64>,
) -> Option<(Reason, String)> {
    let cols = &row.columns;
    let link = get(cols, "previous_hash");
    if link != prev {
        return Some((
            Reason::ChainBroken,
            format!(
                "chain broken: previous_hash {} does not link to {}",
                describe(Some(link)),
                describe(Some(prev))
            ),
        ));
    }
    let verified = verify_row_content(row).and_then(|canonical| {
        if digest_required && decision_without_digest(row) {
            return Err((
                Reason::SubjectDigestMissing,
                "governance_decision row carries no subject_digest, although the receipts layer had begun \
                 earlier in the chain"
                    .to_owned(),
            ));
        }
        verify_gate_record(cols)?;
        match checks {
            Checks::All => verify_row_keyed(row, &canonical, keys, config),
            Checks::ExportOnly => Ok(()),
        }
    });
    if let Err((reason, detail)) = verified {
        // A fingerprint is text the row's writer chose. When the auditor
        // already holds the key the policy enforces, a signature naming any
        // other key cannot be repaired by supplying a key.
        let enforced_key_held = policy.is_some_and(|p| p.enforced_key_held(keys));
        if reason == Reason::SignatureUnknownKey && enforced_key_held {
            return Some((
                Reason::SignatureUnknownKeyAfterPolicy,
                format!("{detail}; attestation is enforced under a key this verifier holds"),
            ));
        }
        return Some((reason, detail));
    }
    if let Some(since) = bound_from {
        if is_decision(cols) && !decision_is_bound(cols) {
            return Some((
                Reason::BindingDowngrade,
                format!(
                    "an unbound decision (no subject_digest or no gate record) after decisions have been bound \
                     since row {since}"
                ),
            ));
        }
    }
    if let Some(p) = policy {
        let claim = get(cols, "authorized_by");
        if claim.is_truthy() && !get(cols, SIGNATURE_FIELD).is_truthy() {
            return Some((
                Reason::UnsignedAfterPolicy,
                format!(
                    "authorized_by claim ({}) carries no signature; attestation has been enforced since row {}",
                    describe(Some(claim)),
                    p.since
                ),
            ));
        }
    }
    None
}

/// `twin_custody.verify_rows(rows, keys)` with the default
/// [`VerifierConfig`] (see [`verify_rows_with`]).
pub fn verify_rows(rows: &[LedgerRow], keys: &KeySet) -> ChainWalk {
    verify_rows_with(rows, keys, &VerifierConfig::default())
}

/// `twin_custody.verify_rows(rows, keys)` over rows already in id order.
///
/// Per row: the link to the previous row (`TAMPERED`), then
/// [`deep_verify_row_with`], then, once a decision on the chain has been
/// bound, a later decision with no `subject_digest` or no gate record
/// (`TRANSPLANTED`, `binding_downgrade`), then, once an
/// `attestation_policy` marker has been passed, an `authorized_by` claim
/// with no signature (`UNATTESTED`).
/// Rows before the first marker are not judged for missing signatures.
///
/// The Python walk stops at the first failing row. This one stops there
/// only when that finding is TERMINAL_BREACH. After a RETRY finding it keeps
/// checking every later row, all of them bounded by `max_rows`, and reports
/// the first TERMINAL_BREACH it finds as [`ChainWalk::escalation`], so a
/// repairable finding on an early row cannot hide tampering further down.
///
/// Which later checks can escalate depends on the keys. The link, the hash,
/// the subject binding, the gate record, the binding cutover and an unsigned
/// claim after the policy marker depend on the export alone and always count. The seed and signature checks count
/// only on rows after an `attestation_policy` marker whose enforced key the
/// verifier holds as trusted: without that key, a seed that does not
/// re-derive may only mean the auditor supplied the wrong key, which is the
/// RETRY the first finding already reports.
pub fn verify_rows_with(rows: &[LedgerRow], keys: &KeySet, config: &VerifierConfig) -> ChainWalk {
    let _span = tracing::info_span!("stack.sentinel.verify_rows", rows = rows.len()).entered();
    let genesis = Value::Str(GENESIS.to_owned());
    let mut prev: &Value = &genesis;
    let mut policy: Option<Policy<'_>> = None;
    let mut first: Option<Finding> = None;
    let mut escalation: Option<Finding> = None;
    let mut rows_checked = 0;
    let mut bound_from: Option<i64> = None;
    let boundary = if config.require_subject_digest {
        receipts_boundary(rows)
    } else {
        None
    };
    for (pos, row) in rows.iter().enumerate() {
        let digest_required = boundary.is_some_and(|b| pos > b);
        rows_checked = pos + 1;
        let checks = match (&first, &policy) {
            (None, _) => Checks::All,
            (Some(_), Some(p)) if p.enforced_key_held(keys) => Checks::All,
            (Some(_), _) => Checks::ExportOnly,
        };
        if let Some((reason, detail)) = check_row(
            row,
            prev,
            policy.as_ref(),
            keys,
            config,
            checks,
            digest_required,
            bound_from,
        ) {
            let terminal = reason.gate_outcome() == GateOutcome::TerminalBreach;
            let finding = Finding {
                reason,
                row_id: Some(row.id),
                row_position: Some(pos),
                detail,
            };
            if first.is_none() {
                first = Some(finding);
                if terminal {
                    break;
                }
            } else if terminal {
                escalation = Some(finding);
                break;
            }
        }
        let cols = &row.columns;
        // `twin_custody.verify_rows` sets this after the row's own checks, so
        // the first bound decision is never judged against itself.
        if bound_from.is_none() && is_decision(cols) && get(cols, "subject_digest").is_truthy() {
            bound_from = Some(row.id);
        }
        if policy.is_none()
            && cols.get("record_kind").and_then(Value::as_str)
                == Some(ATTESTATION_POLICY_RECORD_KIND)
        {
            policy = Some(Policy {
                since: row.id,
                key_fingerprint: cols
                    .get("data")
                    .and_then(Value::as_object)
                    .and_then(|d| d.get("key_fingerprint"))
                    .and_then(Value::as_str),
            });
        }
        prev = get(cols, "current_hash");
    }
    ChainWalk {
        finding: first,
        escalation,
        rows_checked,
    }
}

/// `verify_receipts.load_export`: parse, check the format, and return the
/// rows sorted by `id` (a stable sort, as Python's `sorted` is). Reordering
/// the rows array therefore changes nothing; changing ids does.
///
/// Only the `format` and `rows` members are built; every other top-level
/// member (`columns`, and anything an attacker adds) is checked for syntax
/// and then discarded without being built, so it costs no memory. The
/// parse runs under the allocation budget in `config.json`.
pub fn parse_export(bytes: &[u8], config: &VerifierConfig) -> Result<Vec<LedgerRow>, VerifyError> {
    let _span =
        tracing::info_span!("stack.sentinel.parse_export", export_len = bytes.len()).entered();
    if bytes.len() > config.max_export_bytes {
        return Err(VerifyError::ExportTooLarge {
            len: bytes.len(),
            max: config.max_export_bytes,
        });
    }
    let root = parse_object_keeping(bytes, config.json, &["format", "rows"])
        .map_err(VerifyError::ExportNotJson)?;
    let Some(mut top) = root else {
        return Err(VerifyError::NotAnExport);
    };
    if top.get("format").and_then(Value::as_str) != Some(EXPORT_FORMAT) {
        return Err(VerifyError::NotAnExport);
    }
    let Some(Value::Array(raw_rows)) = top.remove("rows") else {
        return Err(VerifyError::RowsMissing);
    };
    if raw_rows.len() > config.max_rows {
        return Err(VerifyError::TooManyRows {
            len: raw_rows.len(),
            max: config.max_rows,
        });
    }
    let mut rows = Vec::with_capacity(raw_rows.len());
    for (position, raw) in raw_rows.into_iter().enumerate() {
        let Value::Object(columns) = raw else {
            return Err(VerifyError::RowNotAnObject { position });
        };
        let id = match columns.get("id") {
            Some(Value::Int(i)) => i.to_i64().ok_or(VerifyError::RowIdInvalid { position })?,
            _ => return Err(VerifyError::RowIdInvalid { position }),
        };
        rows.push(LedgerRow { id, columns });
    }
    rows.sort_by_key(|r| r.id);
    Ok(rows)
}

/// The offline verifier: a key set the auditor trusts and the caps.
#[derive(Debug, Clone)]
pub struct Verifier {
    config: VerifierConfig,
    keys: KeySet,
}

impl Verifier {
    /// A verifier over `keys`. Refuses a key set with no trusted key (one
    /// that holds only retired keys included), as the Python tool refuses to
    /// run with no trusted key material: every signature and the anchor are
    /// HMACs, and a verdict it could not check is not printed.
    pub fn new(config: VerifierConfig, keys: KeySet) -> Result<Self, VerifyError> {
        if keys.trusted_len() == 0 {
            let err = VerifyError::NoTrustedKeyMaterial;
            telemetry::record_rejected(&err, None);
            tracing::warn!(
                reason = err.label(),
                "stack.sentinel refused to build a verifier with no trusted key"
            );
            return Err(err);
        }
        Ok(Verifier { config, keys })
    }

    /// The caps in force.
    pub fn config(&self) -> &VerifierConfig {
        &self.config
    }

    /// Verify one export against its anchor, as `verify_receipts.py` does.
    ///
    /// `anchor` is the anchor file's bytes, or `None` when there is none;
    /// a missing or unreadable anchor is `TRUNCATED` with no row checked,
    /// exactly as the Python prints `TRUNCATED row=-` when
    /// `read_head_anchor` fails. `Err` means no verdict could be reached
    /// (see [`VerifyError`]). An export over `max_export_bytes` is refused
    /// by its length alone: it is not hashed, and its span and log record
    /// only its length.
    pub fn verify_export(
        &self,
        export: &[u8],
        anchor: Option<&[u8]>,
    ) -> Result<Report, VerifyError> {
        self.verify_export_scoped(export, anchor).map(|s| s.report)
    }

    /// [`Verifier::verify_export`], with the [`Scope`](crate::scope::Scope) of its verdict: which
    /// columns the hash covered, which it did not, and the limitation codes
    /// (see [`crate::scope`]). The report is the one `verify_export` returns;
    /// the telemetry is the same.
    pub fn verify_export_scoped(
        &self,
        export: &[u8],
        anchor: Option<&[u8]>,
    ) -> Result<ScopedReport, VerifyError> {
        let started = Instant::now();
        let span = tracing::info_span!(
            "stack.sentinel.verify_export",
            export_len = export.len(),
            export_sha256 = tracing::field::Empty,
            anchor_len = anchor.map(<[u8]>::len),
            anchor_entries = tracing::field::Empty,
            anchor_sealed_at = tracing::field::Empty,
            anchor_key_fingerprint = tracing::field::Empty,
            verdict = tracing::field::Empty,
            outcome = tracing::field::Empty,
        );
        let _entered = span.enter();
        let result = if export.len() > self.config.max_export_bytes {
            Err(VerifyError::ExportTooLarge {
                len: export.len(),
                max: self.config.max_export_bytes,
            })
        } else {
            let export_sha256 = sha256_hex(export);
            span.record("export_sha256", export_sha256.as_str());
            self.verify_inner(export, anchor, export_sha256)
        };
        match &result {
            Ok(ScopedReport { report, .. }) => {
                span.record("verdict", report.verdict().as_str());
                span.record("outcome", report.gate_outcome().as_str());
                if let Some(a) = &report.anchor {
                    span.record("anchor_entries", a.entries.as_str());
                    span.record("anchor_sealed_at", a.sealed_at.as_str());
                    span.record("anchor_key_fingerprint", a.key_fingerprint.as_str());
                }
                let roles = [
                    ("first", &report.finding),
                    ("also", &report.also),
                    ("escalation", &report.escalation),
                ];
                for (role, found) in roles {
                    if let Some(f) = found {
                        tracing::warn!(
                            finding = role,
                            verdict = f.verdict().as_str(),
                            reason = f.reason.label(),
                            outcome = f.reason.gate_outcome().as_str(),
                            resolution = f.reason.resolution().as_str(),
                            row_id = f.row_id,
                            row_position = f.row_position,
                            "stack.sentinel export failed verification"
                        );
                    }
                }
                telemetry::record_report(report, started.elapsed());
            }
            Err(err) => {
                span.record("outcome", err.gate_outcome().as_str());
                tracing::warn!(
                    reason = err.label(),
                    outcome = err.gate_outcome().as_str(),
                    "stack.sentinel export refused"
                );
                telemetry::record_rejected(err, Some(started.elapsed()));
            }
        }
        result
    }

    fn verify_inner(
        &self,
        export: &[u8],
        anchor: Option<&[u8]>,
        export_sha256: String,
    ) -> Result<ScopedReport, VerifyError> {
        let rows = parse_export(export, &self.config)?;
        let rows_total = rows.len();
        let columns = column_scope(&rows);
        let unhashed = columns.unhashed_columns.clone();
        let other_unhashed = columns.other_unhashed_columns;
        // A decision row with no subject_digest that the walk does not judge.
        let boundary = receipts_boundary(&rows);
        let unjudged_digest = rows.iter().enumerate().any(|(pos, r)| {
            decision_without_digest(r)
                && !(self.config.require_subject_digest && boundary.is_some_and(|b| pos > b))
        });
        let report = |finding, also, escalation, rows_checked, anchor| {
            let report = Report {
                finding,
                also,
                escalation,
                rows_checked,
                rows_total,
                export_sha256: export_sha256.clone(),
                anchor,
                unhashed_columns: unhashed.clone(),
                other_unhashed_columns: other_unhashed,
            };
            let mut scope = columns.clone();
            scope.subject_digest_required = self.config.require_subject_digest;
            scope.limitations = limitations(
                &report,
                !unhashed.is_empty() || other_unhashed,
                unjudged_digest,
            );
            ScopedReport { report, scope }
        };
        let early = |reason, detail: String| {
            let f = Finding {
                reason,
                row_id: None,
                row_position: None,
                detail,
            };
            report(Some(f), None, None, 0, None)
        };
        let parsed: AnchorFile = match anchor {
            None => {
                return Ok(early(
                    Reason::AnchorMissing,
                    "no head anchor was supplied".to_owned(),
                ))
            }
            Some(bytes) => {
                let s = tracing::info_span!(
                    "stack.sentinel.parse_anchor",
                    anchor_len = bytes.len(),
                    anchor_sha256 = tracing::field::Empty
                )
                .entered();
                // An anchor over the cap is refused by its length alone; it
                // is hashed for the log only once it is known to be small.
                if bytes.len() <= self.config.max_anchor_bytes {
                    s.record("anchor_sha256", sha256_hex(bytes).as_str());
                }
                match read_anchor_file(bytes, self.config.max_anchor_bytes, self.config.json) {
                    Ok(a) => a,
                    Err(e) => {
                        return Ok(early(
                            Reason::AnchorUnreadable,
                            format!("anchor cannot be read: {e}"),
                        ))
                    }
                }
            }
        };
        let needed = rows.iter().fold(0usize, |acc, r| {
            acc.saturating_add(keyed_work_bytes(&r.columns, &self.keys))
        });
        if needed > self.config.max_keyed_bytes {
            return Err(VerifyError::KeyedWorkOverBudget {
                needed,
                max: self.config.max_keyed_bytes,
            });
        }
        let walk = verify_rows_with(&rows, &self.keys, &self.config);
        let anchored = {
            let _s = tracing::info_span!("stack.sentinel.check_anchor").entered();
            check_anchor_file_with(&rows, &parsed, &self.keys, &self.config)
        };
        let vouched = !anchored.as_ref().is_some_and(|f| {
            matches!(
                f.reason,
                Reason::AnchorInvalid
                    | Reason::AnchorUnknownKey
                    | Reason::AnchorUnverifiable
                    | Reason::AnchorRetiredKey
            )
        });
        let summary = Some(anchor_summary(&parsed.anchor, vouched));
        let (finding, also) = match (walk.finding, anchored) {
            (Some(row), anchor_finding) => (Some(row), anchor_finding),
            (None, anchor_finding) => (anchor_finding, None),
        };
        Ok(report(
            finding,
            also,
            walk.escalation,
            walk.rows_checked,
            summary,
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod gate_tests {
    //! Expected values below are written out by hand from
    //! `canonical_fields.gate_record` / `gate_outcome_of` and Python's `==`,
    //! not computed by the code under test.
    use super::*;
    use crate::pyjson::{parse, ParseLimits};

    fn v(text: &str) -> Value {
        parse(text.as_bytes(), ParseLimits::default()).unwrap()
    }

    fn row(text: &str) -> Object {
        v(text).as_object().unwrap().clone()
    }

    #[test]
    fn python_equality_across_number_types_and_containers() {
        assert_eq!(py_eq(&v("1"), &v("true")), Some(true));
        assert_eq!(py_eq(&v("1"), &v("1.0")), Some(true));
        assert_eq!(py_eq(&v("0"), &v("-0.0")), Some(true));
        assert_eq!(py_eq(&v("1"), &v("\"1\"")), Some(false));
        assert_eq!(py_eq(&v("null"), &v("0")), Some(false));
        assert_eq!(py_eq(&v("[]"), &v("{}")), Some(false));
        // Nested NaNs from one json.load are one object, so Python's
        // container comparison finds them equal (checked on CPython 3.11).
        assert_eq!(py_eq(&v("[NaN]"), &v("[NaN]")), Some(true));
        assert_eq!(py_eq(&v("{\"n\": NaN}"), &v("{\"n\": NaN}")), Some(true));
        assert_eq!(py_eq(&v("[NaN]"), &v("[0.0]")), Some(false));
        assert_eq!(
            py_eq(&v("9007199254740993"), &v("9007199254740992.0")),
            Some(false)
        );
        assert_eq!(
            py_eq(&v("{\"a\": [1, 2.0]}"), &v("{\"a\": [1.0, 2]}")),
            Some(true)
        );
        assert_eq!(
            py_eq(&v("{\"a\": 1}"), &v("{\"a\": 1, \"b\": 2}")),
            Some(false)
        );
        // An int beyond i64 against a float: not decided here, so callers fail closed.
        assert_eq!(
            py_eq(&v("18446744073709551616"), &v("1.8446744073709552e19")),
            None
        );
        assert_eq!(
            py_eq(&v("18446744073709551616"), &v("18446744073709551616")),
            Some(true)
        );
    }

    #[test]
    fn the_outcome_reads_approved_then_safe_by_identity_with_true() {
        assert_eq!(gate_outcome_of(&row(r#"{"approved": true}"#)), "pass");
        assert_eq!(
            gate_outcome_of(&row(r#"{"approved": 1}"#)),
            "terminal_breach"
        );
        assert_eq!(
            gate_outcome_of(&row(r#"{"approved": "true"}"#)),
            "terminal_breach"
        );
        assert_eq!(gate_outcome_of(&row(r#"{"safe": true}"#)), "pass");
        assert_eq!(
            gate_outcome_of(&row(r#"{"approved": false, "safe": true}"#)),
            "terminal_breach"
        );
        assert_eq!(
            gate_outcome_of(&row(r#"{"approved": true, "safe": false}"#)),
            "pass"
        );
        assert_eq!(
            gate_outcome_of(&row(r#"{"risk": "high"}"#)),
            "terminal_breach"
        );
    }

    const DIGEST: &str =
        "\"subject_digest\": \"0000000000000000000000000000000000000000000000000000000000000000\"";

    fn decision(output: &str, digest: bool) -> Object {
        let d = if digest {
            format!(", {DIGEST}")
        } else {
            String::new()
        };
        row(&format!(
            r#"{{"record_kind": "governance_decision", "cassette_version": "ivr:standard-ivr:2.0.2",
                "decision_output": {output}{d}}}"#
        ))
    }

    fn reason(cols: &Object) -> Option<Reason> {
        verify_gate_record(cols).err().map(|(r, _)| r)
    }

    #[test]
    fn a_bound_decision_must_carry_exactly_the_writers_record() {
        let ok = r#"{"safe": false, "gate": {"name": "ivr:standard-ivr:2.0.2", "position": "omega", "outcome": "terminal_breach"}}"#;
        assert_eq!(reason(&decision(ok, true)), None);
        for bad in [
            r#"{"safe": false, "gate": {"name": "ivr:standard-ivr:2.0.2", "position": "omega", "outcome": "pass"}}"#,
            r#"{"safe": false, "gate": {"name": "mortgage:other:1.0.3", "position": "omega", "outcome": "terminal_breach"}}"#,
            r#"{"safe": false, "gate": {"name": "ivr:standard-ivr:2.0.2", "position": "alpha", "outcome": "terminal_breach"}}"#,
            r#"{"safe": false, "gate": {"position": "omega", "outcome": "terminal_breach"}}"#,
            r#"{"safe": false, "gate": {"name": "ivr:standard-ivr:2.0.2", "position": "omega", "outcome": "terminal_breach", "x": 1}}"#,
            r#"{"safe": false, "gate": "front-door"}"#,
            r#"{"approved": "false", "gate": {"name": "ivr:standard-ivr:2.0.2", "position": "omega", "outcome": "pass"}}"#,
        ] {
            assert_eq!(
                reason(&decision(bad, true)),
                Some(Reason::GateRecordMismatch),
                "{bad}"
            );
        }
    }

    #[test]
    fn an_unbound_decision_is_judged_only_when_it_carries_the_writers_stamp() {
        // A pre-binding writer stored a caller's "gate" key like any other key.
        assert_eq!(
            reason(&decision(r#"{"safe": true, "gate": "front-door"}"#, false)),
            None
        );
        assert_eq!(reason(&decision(r#"{"safe": false}"#, false)), None);
        let stamp = r#"{"safe": false, "gate": {"name": "ivr:standard-ivr:2.0.2", "position": "omega", "outcome": "terminal_breach"}}"#;
        assert_eq!(
            reason(&decision(stamp, false)),
            Some(Reason::GateWithoutSubjectDigest)
        );
        // A NaN cassette_version stamped as the gate name is still the
        // writer's stamp: Python compares the two mappings and finds them equal.
        let nan = row(
            r#"{"record_kind": "governance_decision", "cassette_version": NaN,
                "decision_output": {"safe": false, "gate": {"name": NaN, "position": "omega", "outcome": "terminal_breach"}}}"#,
        );
        assert_eq!(reason(&nan), Some(Reason::GateWithoutSubjectDigest));
        // Other record kinds are not decisions and are not judged.
        let mut other = decision(stamp, false);
        other.insert("record_kind".to_owned(), Value::Str("legacy".to_owned()));
        assert_eq!(reason(&other), None);
    }

    #[test]
    fn binding_needs_both_a_digest_and_a_gate_key() {
        assert!(decision_is_bound(&decision(
            r#"{"gate": "anything"}"#,
            true
        )));
        assert!(!decision_is_bound(&decision(r#"{"safe": true}"#, true)));
        assert!(!decision_is_bound(&decision(
            r#"{"gate": "anything"}"#,
            false
        )));
    }
}
