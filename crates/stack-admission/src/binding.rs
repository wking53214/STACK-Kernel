//! CNS binding: the kernel recomputes what CNS bound and checks it
//! against its own policy. Nothing claimed by the payload is compared
//! with anything else claimed by the payload; every comparison has the
//! kernel's own recomputation on one side.
//!
//! * The subject digest is `cns.gate.subject_digest(subject)`, recomputed
//!   with `stack_trident::cns_digest` over the restricted domain.
//! * Every verdict must bind to that digest: its `digest` field equals the
//!   recomputed digest, and its `subject` names the same identity as every
//!   other verdict. A verdict bound to other content, or to nothing, is a
//!   verdict for something else.
//! * The decision root is `subject_digest({"seats", "verdicts"})`,
//!   recomputed with `stack_receipt::decision_root` (held to roots the real
//!   CNS SuperGate produced) and compared with the claimed root.
//! * The roster is checked against the kernel's required seats with
//!   `stack_receipt::check_authorized_decision`: non-empty, no duplicate,
//!   one bound PASS per seat, every required seat present and passed,
//!   alpha before omega, no verdict for an unseated gate.
//!
//! * With `KernelPolicy::recompute_same_subject` set, a decision that
//!   carries the `CNS:same_subject` seat this kernel requires is held to a
//!   different binding rule ([`check_under`]). The subject is exactly
//!   `{"identity", "digest"}`: the document's name and the digest every seat
//!   agreed on. The kernel recomputes the one `same_subject` verdict from
//!   that name, that digest and every other seat of the decision, sorted,
//!   and requires the claimed verdict to equal it. The other verdicts are
//!   not compared with the subject digest: each seat binds its own record,
//!   and the agreement verdict is what ties them to one document. The root
//!   and the roster are checked as above. With the setting off, or for a
//!   decision without that seat, nothing here changes.
//!
//! A decision that passes every check here still authorizes nothing. It
//! is one input the capability must agree with.

use serde_json::{json, Value};
use stack_authority::Digest32;
use stack_receipt::record::check_text;
use stack_receipt::{
    check_authorized_decision, decision_root, CnsValue, DecisionEvidence, DecisionFinding,
    RosterPolicy, MAX_TEXT_BYTES,
};
use stack_trident::canonical::{CanonicalError, Limits};
use stack_trident::cns_digest::subject_digest_raw;

use crate::config::{SAME_SUBJECT_GATE, SAME_SUBJECT_SEAT};
use crate::payload::DecisionClaim;

/// One reason a decision is not bound to this subject under this policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingFinding {
    /// The claimed root is not the root of the claimed seats and verdicts.
    RootMismatch,
    /// A verdict's `digest` is not the recomputed subject digest.
    VerdictNotBoundToSubject {
        /// The gate.
        gate: String,
    },
    /// The verdicts do not all name one subject identity.
    IdentityDisagreement,
    /// Under the `same_subject` rule: the subject is not exactly
    /// `{"identity": text, "digest": 64 lowercase hex}`.
    SubjectNotAgreementShaped,
    /// Under the `same_subject` rule: the decision does not carry exactly
    /// one `same_subject` verdict that names `same_subject` and binds the
    /// digest the kernel recomputed from the subject's identity, its digest
    /// and every other seat of the decision.
    AgreementNotRecomputed,
    /// Outside the `same_subject` rule: the decision carries the
    /// `CNS:same_subject` seat, and nothing here recomputes what it claims.
    AgreementSeatNotAllowed,
    /// A roster or verdict problem under the kernel's policy.
    Decision(DecisionFinding),
}

/// The CNS subject digest of `subject`, recomputed over the restricted
/// domain. `None` when the content lies outside it (which the Trident's
/// grammar already refuses).
pub fn subject_digest(subject: &Value, limits: &Limits) -> Result<Digest32, CanonicalError> {
    subject_digest_raw(subject, limits).map(Digest32::from_bytes)
}

/// The one identity every bound verdict names, for the receipt's
/// `Subject.identity`. Falls back to a fixed label when no verdict is
/// bound; the binding check then refuses the decision anyway.
pub fn identity(claim: &DecisionClaim) -> String {
    claim
        .verdicts
        .iter()
        .find(|v| !v.subject.is_empty())
        .map_or_else(|| "unbound".to_owned(), |v| v.subject.clone())
}

/// The root of the claimed seats and verdicts, as the kernel computes it.
pub fn recomputed_root(claim: &DecisionClaim) -> Digest32 {
    decision_root(&claim.seats, &claim.verdicts)
}

/// The decision as receipt evidence: the claimed seats and verdicts with
/// the root the kernel recomputed from them, so a verifier recomputing
/// the root agrees and a refused request leaves a log that verifies. A
/// claimed root that differs is a binding finding
/// ([`BindingFinding::RootMismatch`]), recorded in the rejection reason;
/// writing the false root itself into the log would make the kernel's
/// honest record of a refusal read as a tampered log.
pub fn evidence(claim: &DecisionClaim, root: Digest32) -> DecisionEvidence {
    DecisionEvidence {
        root,
        seats: claim.seats.clone(),
        verdicts: claim.verdicts.clone(),
    }
}

/// Every reason `claim` is not a bound, policy-complete decision about
/// the content whose recomputed digest is `subject_digest`. Empty means
/// bound and complete. The recomputed root is the second value, for the
/// `ActionRequest`; it equals the claim's root whenever the findings are
/// empty. A decision that carries the `CNS:same_subject` seat is always
/// refused here, whoever filled it: only [`check_under`] recomputes it.
pub fn check(
    claim: &DecisionClaim,
    subject_digest: &Digest32,
    policy: &RosterPolicy,
) -> (Vec<BindingFinding>, Digest32) {
    let mut out = Vec::new();
    let recomputed = recomputed_root(claim);
    if !recomputed.ct_eq(&claim.root) {
        out.push(BindingFinding::RootMismatch);
    }
    let expected_hex = subject_digest.to_hex();
    for v in &claim.verdicts {
        if v.digest != expected_hex {
            out.push(BindingFinding::VerdictNotBoundToSubject {
                gate: v.gate.clone(),
            });
        }
    }
    let identities: Vec<&str> = claim.verdicts.iter().map(|v| v.subject.as_str()).collect();
    if identities.windows(2).any(|w| w[0] != w[1]) {
        out.push(BindingFinding::IdentityDisagreement);
    }
    if claim.seats.iter().any(|s| s == SAME_SUBJECT_SEAT) {
        out.push(BindingFinding::AgreementSeatNotAllowed);
    }
    out.extend(
        check_authorized_decision(&evidence(claim, recomputed), Some(policy))
            .into_iter()
            .map(BindingFinding::Decision),
    );
    (out, recomputed)
}

/// Whether the `same_subject` rule applies to `claim`: the operator turned
/// it on, this kernel requires the `CNS:same_subject` seat, and the decision
/// carries it. In every other case the strict rule of [`check`] applies.
pub fn same_subject_applies(
    claim: &DecisionClaim,
    policy: &RosterPolicy,
    recompute_same_subject: bool,
) -> bool {
    recompute_same_subject
        && policy.required_seats.iter().any(|s| s == SAME_SUBJECT_SEAT)
        && claim.seats.iter().any(|s| s == SAME_SUBJECT_SEAT)
}

/// The identity and digest a `same_subject` subject names, when the
/// subject is exactly `{"identity": text, "digest": 64 lowercase hex}` and
/// nothing else. The identity must be text the receipt can record as
/// `Subject.identity` (1 to `MAX_TEXT_BYTES` bytes, no control character),
/// so that a refusal under the rule is always recordable.
pub fn agreed_subject(subject: &Value) -> Option<(&str, &str)> {
    let map = subject.as_object()?;
    if map.len() != 2 {
        return None;
    }
    let identity = map.get("identity")?.as_str()?;
    let digest = map.get("digest")?.as_str()?;
    let hex = digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let recordable = check_text("subject.identity", identity, 1, MAX_TEXT_BYTES).is_ok();
    (recordable && hex).then_some((identity, digest))
}

/// The digest CNS's `SubjectAgreement` gate binds on a PASS,
/// `subject_digest({"identity", "digest", "seats": sorted(seats)})`, over
/// every seat of `claim` but the pseudo seat itself. `None` when no other
/// seat is left to agree, or the object lies outside the restricted domain.
fn agreement_digest(
    claim: &DecisionClaim,
    identity: &str,
    digest: &str,
    limits: &Limits,
) -> Option<String> {
    let mut seats: Vec<&str> = claim
        .seats
        .iter()
        .map(String::as_str)
        .filter(|s| *s != SAME_SUBJECT_SEAT)
        .collect();
    if seats.is_empty() {
        return None;
    }
    seats.sort_unstable();
    let bound = json!({"identity": identity, "digest": digest, "seats": seats});
    subject_digest(&bound, limits).ok().map(|d| d.to_hex())
}

/// [`identity`], except that under the `same_subject` rule the identity is
/// the one the subject names.
pub fn identity_under(
    claim: &DecisionClaim,
    subject: &Value,
    policy: &RosterPolicy,
    recompute_same_subject: bool,
) -> String {
    if same_subject_applies(claim, policy, recompute_same_subject) {
        if let Some((identity, _)) = agreed_subject(subject) {
            return identity.to_owned();
        }
    }
    identity(claim)
}

/// [`check`], except for a decision the `same_subject` rule applies to
/// ([`same_subject_applies`]). For such a decision the findings are: a root
/// mismatch; a subject that is not `{"identity", "digest"}`; a `same_subject`
/// verdict that is missing, repeated, names anything but `same_subject`, or
/// does not bind the digest the kernel recomputed; and every roster finding
/// of [`check`]. The other verdicts must be bound PASS verdicts on the
/// roster, but they are not compared with the subject digest or with each
/// other's subject. `subject_digest` is the kernel's digest of `subject`.
pub fn check_under(
    claim: &DecisionClaim,
    subject: &Value,
    subject_digest: &Digest32,
    policy: &RosterPolicy,
    recompute_same_subject: bool,
    limits: &Limits,
) -> (Vec<BindingFinding>, Digest32) {
    if !same_subject_applies(claim, policy, recompute_same_subject) {
        return check(claim, subject_digest, policy);
    }
    let mut out = Vec::new();
    let recomputed = recomputed_root(claim);
    if !recomputed.ct_eq(&claim.root) {
        out.push(BindingFinding::RootMismatch);
    }
    match agreed_subject(subject) {
        None => out.push(BindingFinding::SubjectNotAgreementShaped),
        Some((identity, digest)) => {
            let expected = agreement_digest(claim, identity, digest, limits);
            let mut agreement = claim
                .verdicts
                .iter()
                .filter(|v| v.gate == SAME_SUBJECT_GATE);
            let recomputed_one = match (agreement.next(), agreement.next(), expected) {
                (Some(v), None, Some(expected)) => {
                    v.subject == SAME_SUBJECT_GATE && v.digest == expected
                }
                _ => false,
            };
            if !recomputed_one {
                out.push(BindingFinding::AgreementNotRecomputed);
            }
        }
    }
    out.extend(
        check_authorized_decision(&evidence(claim, recomputed), Some(policy))
            .into_iter()
            .map(BindingFinding::Decision),
    );
    (out, recomputed)
}

/// Converts restricted-domain JSON into the receipt verifier's CNS value,
/// so an auditor can hand the subject content to `Expectations`. `None`
/// for a float or an integer outside `i64`, which the restricted domain
/// never carries.
pub fn cns_value(v: &Value) -> Option<CnsValue> {
    Some(match v {
        Value::Null => CnsValue::Null,
        Value::Bool(b) => CnsValue::Bool(*b),
        Value::Number(n) => CnsValue::Int(n.as_i64()?),
        Value::String(s) => CnsValue::Str(s.clone()),
        Value::Array(items) => {
            CnsValue::List(items.iter().map(cns_value).collect::<Option<Vec<_>>>()?)
        }
        Value::Object(map) => CnsValue::Map(
            map.iter()
                .map(|(k, v)| cns_value(v).map(|v| (k.clone(), v)))
                .collect::<Option<_>>()?,
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use stack_receipt::{GateOutcome, GatePosition, Verdict};

    fn limits() -> Limits {
        stack_trident::TridentConfig::default().limits()
    }

    #[test]
    fn the_two_digest_implementations_agree_on_restricted_content() {
        let v = json!({"doc": "x", "n": [1, -2, {"deep": [null, true, "é"]}], "z": {}});
        let trident = subject_digest(&v, &limits()).unwrap_or_else(|e| panic!("{e}"));
        let receipt = stack_receipt::subject_digest(&cns_value(&v).unwrap_or(CnsValue::Null));
        assert_eq!(trident, receipt);
        assert!(cns_value(&json!(1.5)).is_none());
    }

    #[test]
    fn a_bound_complete_decision_has_no_finding_and_everything_else_does() {
        let subject = json!({"doc": "x"});
        let digest = subject_digest(&subject, &limits()).unwrap_or_else(|e| panic!("{e}"));
        let verdict = |gate: &str, position, outcome| Verdict {
            gate: gate.into(),
            position,
            outcome,
            subject: "x".into(),
            digest: digest.to_hex(),
        };
        let seats = vec!["Governance_Gateway:door".to_owned(), "DIT:judge".to_owned()];
        let verdicts = vec![
            verdict("door", GatePosition::Alpha, GateOutcome::Pass),
            verdict("judge", GatePosition::Omega, GateOutcome::Pass),
        ];
        let claim = DecisionClaim {
            root: decision_root(&seats, &verdicts),
            seats,
            verdicts,
        };
        let policy = RosterPolicy {
            required_seats: vec!["Governance_Gateway:door".into(), "DIT:judge".into()],
            ..RosterPolicy::default()
        };
        let (findings, root) = check(&claim, &digest, &policy);
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(root, claim.root);
        assert_eq!(identity(&claim), "x");

        let mut bad_root = claim.clone();
        bad_root.root = Digest32::from_bytes([0; 32]);
        assert_eq!(
            check(&bad_root, &digest, &policy).0,
            vec![BindingFinding::RootMismatch]
        );

        let other = Digest32::from_bytes([1; 32]);
        let (f, _) = check(&claim, &other, &policy);
        assert_eq!(
            f,
            vec![
                BindingFinding::VerdictNotBoundToSubject {
                    gate: "door".into()
                },
                BindingFinding::VerdictNotBoundToSubject {
                    gate: "judge".into()
                },
            ]
        );

        let mut split = claim.clone();
        split.verdicts[1].subject = "y".into();
        split.root = decision_root(&split.seats, &split.verdicts);
        assert_eq!(
            check(&split, &digest, &policy).0,
            vec![BindingFinding::IdentityDisagreement]
        );

        let stricter = RosterPolicy {
            required_seats: vec!["HERALD:confidence".into()],
            ..RosterPolicy::default()
        };
        assert_eq!(
            check(&claim, &digest, &stricter).0,
            vec![BindingFinding::Decision(
                DecisionFinding::RequiredSeatMissing("HERALD:confidence".into())
            )]
        );

        let empty = DecisionClaim {
            seats: vec![],
            verdicts: vec![],
            root: decision_root(&[], &[]),
        };
        let (f, _) = check(&empty, &digest, &policy);
        assert_eq!(f[0], BindingFinding::Decision(DecisionFinding::EmptyRoster));
        assert_eq!(identity(&empty), "unbound");
    }

    // ---- The same_subject rule, against decisions the real CNS SuperGate made ----

    /// A fixture decision (`tests/fixtures/cns-governed-decisions.json`), with
    /// the subject a `same_subject` request carries for it: the identity and
    /// the digest CNS's seats agreed on.
    fn fixture(name: &str) -> (DecisionClaim, Value) {
        let all: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/cns-governed-decisions.json"
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        let case = all["cases"]
            .as_array()
            .and_then(|cases| cases.iter().find(|c| c["name"] == name))
            .unwrap_or_else(|| panic!("no fixture case {name}"))
            .clone();
        let text = |v: &Value| {
            v.as_str()
                .unwrap_or_else(|| panic!("not text: {v}"))
                .to_owned()
        };
        let verdicts = case["verdicts"]
            .as_array()
            .unwrap_or_else(|| panic!("verdicts"))
            .iter()
            .map(|v| Verdict {
                gate: text(&v["gate"]),
                position: GatePosition::parse(&text(&v["position"]))
                    .unwrap_or_else(|| panic!("position")),
                outcome: GateOutcome::parse(&text(&v["outcome"]))
                    .unwrap_or_else(|| panic!("outcome")),
                subject: text(&v["subject"]),
                digest: text(&v["digest"]),
            })
            .collect();
        let claim = DecisionClaim {
            seats: case["seats"]
                .as_array()
                .unwrap_or_else(|| panic!("seats"))
                .iter()
                .map(text)
                .collect(),
            verdicts,
            root: Digest32::from_hex(&text(&case["root"])).unwrap_or_else(|| panic!("root")),
        };
        (
            claim,
            json!({"identity": case["identity"], "digest": case["subject_digest"]}),
        )
    }

    fn same_subject_policy(required: &[&str]) -> RosterPolicy {
        RosterPolicy {
            required_seats: required.iter().map(|s| (*s).to_owned()).collect(),
            seat_positions: required
                .iter()
                .map(|s| {
                    let position = if *s == "DIT:judge" {
                        GatePosition::Omega
                    } else {
                        GatePosition::Alpha
                    };
                    ((*s).to_owned(), position)
                })
                .collect(),
        }
    }

    const SPINE_SEATS: [&str; 3] = ["CNS:same_subject", "Governance_Gateway:door", "DIT:judge"];

    fn under(
        claim: &DecisionClaim,
        subject: &Value,
        policy: &RosterPolicy,
        on: bool,
    ) -> Vec<BindingFinding> {
        let digest = subject_digest(subject, &limits()).unwrap_or_else(|e| panic!("{e}"));
        check_under(claim, subject, &digest, policy, on, &limits()).0
    }

    fn rerooted(mut claim: DecisionClaim) -> DecisionClaim {
        claim.root = decision_root(&claim.seats, &claim.verdicts);
        claim
    }

    #[test]
    fn the_kernel_recomputes_the_agreement_verdict_the_real_cns_bound() {
        let policy = same_subject_policy(&SPINE_SEATS);
        for name in ["same_subject_all_pass", "same_subject_own_records"] {
            let (claim, subject) = fixture(name);
            let digest = subject_digest(&subject, &limits()).unwrap_or_else(|e| panic!("{e}"));
            let (findings, root) = check_under(&claim, &subject, &digest, &policy, true, &limits());
            assert!(findings.is_empty(), "{name}: {findings:?}");
            assert_eq!(root, claim.root, "{name}");
            assert_eq!(
                identity_under(&claim, &subject, &policy, true),
                "invoice-42",
                "{name}"
            );
        }
    }

    #[test]
    fn the_same_subject_rule_applies_only_when_switched_on_for_a_required_seat_the_decision_carries(
    ) {
        let policy = same_subject_policy(&SPINE_SEATS);
        let (claim, subject) = fixture("same_subject_own_records");
        let digest = subject_digest(&subject, &limits()).unwrap_or_else(|e| panic!("{e}"));

        // Switch off: exactly the strict rule, which refuses every verdict.
        let off = check_under(&claim, &subject, &digest, &policy, false, &limits());
        assert_eq!(off, check(&claim, &digest, &policy));
        assert!(
            off.0.contains(&BindingFinding::IdentityDisagreement),
            "{:?}",
            off.0
        );
        assert_eq!(
            identity_under(&claim, &subject, &policy, false),
            identity(&claim)
        );

        // Switch on, but this kernel does not require the pseudo seat: the strict rule.
        let not_required = same_subject_policy(&["Governance_Gateway:door", "DIT:judge"]);
        assert!(!same_subject_applies(&claim, &not_required, true));
        assert_eq!(
            check_under(&claim, &subject, &digest, &not_required, true, &limits()),
            check(&claim, &digest, &not_required)
        );

        // Switch on and the seat required, but the decision does not carry it: the strict
        // rule, which also reports the missing seat.
        let (plain, _) = fixture("all_pass");
        assert!(!same_subject_applies(&plain, &policy, true));
        let f = under(&plain, &subject, &policy, true);
        assert!(
            f.contains(&BindingFinding::Decision(
                DecisionFinding::RequiredSeatMissing("CNS:same_subject".into())
            )),
            "{f:?}"
        );
        assert!(
            f.contains(&BindingFinding::VerdictNotBoundToSubject {
                gate: "door".into()
            }),
            "{f:?}"
        );
    }

    #[test]
    fn a_subject_that_is_not_exactly_an_identity_and_a_digest_is_refused_under_the_rule() {
        let policy = same_subject_policy(&SPINE_SEATS);
        let (claim, good) = fixture("same_subject_own_records");
        let digest = good["digest"]
            .as_str()
            .unwrap_or_else(|| panic!("digest"))
            .to_owned();
        for subject in [
            json!({"doc": "invoice-42", "amount": 1200}),
            json!({"identity": "invoice-42"}),
            json!({"identity": "invoice-42", "digest": digest, "extra": 1}),
            json!({"identity": "", "digest": digest}),
            json!({"identity": "a".repeat(MAX_TEXT_BYTES + 1), "digest": digest}),
            json!({"identity": "invoice-42\n", "digest": digest}),
            json!({"identity": 42, "digest": digest}),
            json!({"identity": "invoice-42", "digest": digest.to_uppercase()}),
            json!({"identity": "invoice-42", "digest": &digest[..63]}),
            json!(["invoice-42", digest]),
        ] {
            let f = under(&claim, &subject, &policy, true);
            assert_eq!(
                f,
                vec![BindingFinding::SubjectNotAgreementShaped],
                "{subject}"
            );
            assert_eq!(
                identity_under(&claim, &subject, &policy, true),
                identity(&claim),
                "{subject}"
            );
        }
    }

    #[test]
    fn a_decision_whose_agreement_is_about_something_else_is_refused_under_the_rule() {
        let policy = same_subject_policy(&SPINE_SEATS);
        let (claim, subject) = fixture("same_subject_own_records");
        let not_recomputed = vec![BindingFinding::AgreementNotRecomputed];

        // Another document's digest, or another document's name.
        let mut other = subject.clone();
        other["digest"] = json!("0".repeat(64));
        assert_eq!(under(&claim, &other, &policy, true), not_recomputed);
        let mut renamed = subject.clone();
        renamed["identity"] = json!("invoice-43");
        assert_eq!(under(&claim, &renamed, &policy, true), not_recomputed);

        // The agreement verdict names something other than itself.
        let mut c = claim.clone();
        c.verdicts[0].subject = "invoice-42".into();
        assert_eq!(under(&rerooted(c), &subject, &policy, true), not_recomputed);

        // The agreement verdict of the other fixture decision: the same seats and document,
        // so it is the same verdict, and moving it across is not an edit at all.
        let (other_decision, _) = fixture("same_subject_all_pass");
        assert_eq!(other_decision.verdicts[0], claim.verdicts[0]);

        // A root that is not the root of what is claimed.
        let mut c = claim.clone();
        c.root = Digest32::from_bytes([0; 32]);
        assert_eq!(
            under(&c, &subject, &policy, true),
            vec![BindingFinding::RootMismatch]
        );
    }

    #[test]
    fn a_seat_cannot_be_added_to_or_left_out_of_the_agreement() {
        let (claim, subject) = fixture("same_subject_own_records");

        // A seat added after CNS decided, with its own passing verdict, re-rooted: the
        // agreement CNS bound does not list it.
        let mut added = claim.clone();
        added.seats.push("HERALD:confidence".into());
        added.verdicts.push(Verdict {
            gate: "confidence".into(),
            position: GatePosition::Omega,
            outcome: GateOutcome::Pass,
            subject: "confidence-record".into(),
            digest: "1".repeat(64),
        });
        let f = under(
            &rerooted(added),
            &subject,
            &same_subject_policy(&SPINE_SEATS),
            true,
        );
        assert_eq!(f, vec![BindingFinding::AgreementNotRecomputed]);

        // A seat dropped, re-rooted, under a policy that does not require it: the agreement
        // CNS bound lists a seat the decision no longer carries.
        let mut dropped = claim.clone();
        dropped.seats.retain(|s| s != "DIT:judge");
        dropped.verdicts.retain(|v| v.gate != "judge");
        let policy = same_subject_policy(&["CNS:same_subject", "Governance_Gateway:door"]);
        let f = under(&rerooted(dropped), &subject, &policy, true);
        assert_eq!(f, vec![BindingFinding::AgreementNotRecomputed]);

        // Nothing left to agree: the pseudo seat alone, with the agreement digest over an empty
        // seat list (computed by CNS's own subject_digest, in Python). CNS never makes such a
        // decision; without the kernel's own refusal this one would recompute.
        let mut alone = claim.clone();
        alone.seats.retain(|s| s == "CNS:same_subject");
        alone.verdicts.retain(|v| v.gate == "same_subject");
        alone.verdicts[0].digest =
            "491ed7074fee8dd5dbe12f8c878b1e9da0f96b50a413cabfbbd1f10589fd9f9a".into();
        let policy = same_subject_policy(&["CNS:same_subject"]);
        let f = under(&rerooted(alone), &subject, &policy, true);
        assert_eq!(f, vec![BindingFinding::AgreementNotRecomputed]);
    }

    #[test]
    fn the_longest_recordable_identity_is_still_a_subject_and_the_seats_sort_as_cns_sorts_them() {
        // An identity at the receipt's limit is a subject; it is just not this decision's.
        let policy = same_subject_policy(&SPINE_SEATS);
        let (claim, good) = fixture("same_subject_own_records");
        let long = json!({"identity": "a".repeat(MAX_TEXT_BYTES), "digest": good["digest"]});
        assert_eq!(
            under(&claim, &long, &policy, true),
            vec![BindingFinding::AgreementNotRecomputed]
        );

        // Seat names outside ASCII, given out of order. The agreement digest is the one CNS's
        // own subject_digest gives for Python's sorted() of the same names (computed in Python).
        let names = ["Zeta:z", "😀grin:g", "alpha:a", "Ωmega:o", "éclair:e"];
        let digest = "ab".repeat(32);
        let subject = json!({"identity": "doc-1", "digest": digest});
        let pass = |gate: &str, subject: &str, digest: &str| Verdict {
            gate: gate.into(),
            position: GatePosition::Alpha,
            outcome: GateOutcome::Pass,
            subject: subject.into(),
            digest: digest.into(),
        };
        let mut seats = vec!["CNS:same_subject".to_owned()];
        let mut verdicts = vec![pass(
            "same_subject",
            "same_subject",
            "bd886c9374bccdf74966f88cc9f6f9d375993326c1ee616e64276d0f670b730a",
        )];
        for name in names {
            let gate = name.split_once(':').map_or(name, |(_, gate)| gate);
            seats.push(name.to_owned());
            verdicts.push(pass(gate, "its-own-record", &"1".repeat(64)));
        }
        let claim = DecisionClaim {
            root: decision_root(&seats, &verdicts),
            seats,
            verdicts,
        };
        let policy = RosterPolicy::new(["CNS:same_subject"]);
        let f = under(&claim, &subject, &policy, true);
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn a_stand_in_for_the_agreement_seat_is_refused_when_the_rule_does_not_apply() {
        // Every verdict claims the document's own digest, the stand-in's too, so nothing else
        // in the strict rule objects to it.
        let (claim, subject) = fixture("all_pass");
        let digest = subject_digest(&subject, &limits()).unwrap_or_else(|e| panic!("{e:?}"));
        let mut stood_in = claim.clone();
        let mut verdict = claim.verdicts[0].clone();
        verdict.gate = "same_subject".into();
        stood_in.seats.insert(0, "CNS:same_subject".into());
        stood_in.verdicts.insert(0, verdict);
        for verdict in &mut stood_in.verdicts {
            verdict.digest = digest.to_hex();
        }
        let stood_in = rerooted(stood_in);
        for policy in [
            same_subject_policy(&SPINE_SEATS),
            same_subject_policy(&["Governance_Gateway:door", "DIT:judge"]),
        ] {
            assert_eq!(
                check_under(&stood_in, &subject, &digest, &policy, false, &limits()).0,
                vec![BindingFinding::AgreementSeatNotAllowed]
            );
        }
    }

    #[test]
    fn another_repositorys_same_subject_seat_does_not_count() {
        let policy = same_subject_policy(&SPINE_SEATS);
        let (claim, subject) = fixture("same_subject_own_records");

        // In place of the CNS seat: the rule does not apply, and the strict rule refuses.
        let mut swapped = claim.clone();
        swapped.seats[0] = "Evil:same_subject".into();
        let swapped = rerooted(swapped);
        assert!(!same_subject_applies(&swapped, &policy, true));
        let f = under(&swapped, &subject, &policy, true);
        assert!(
            f.contains(&BindingFinding::Decision(
                DecisionFinding::RequiredSeatMissing("CNS:same_subject".into())
            )),
            "{f:?}"
        );
        assert!(f.contains(&BindingFinding::IdentityDisagreement), "{f:?}");

        // Beside the CNS seat: two seats share the gate name, and the agreement no longer
        // lists every seat.
        let mut beside = claim.clone();
        beside.seats.push("Evil:same_subject".into());
        let f = under(&rerooted(beside), &subject, &policy, true);
        assert!(
            f.contains(&BindingFinding::Decision(
                DecisionFinding::DuplicateGateName("same_subject".into())
            )),
            "{f:?}"
        );
        assert!(f.contains(&BindingFinding::AgreementNotRecomputed), "{f:?}");
    }

    #[test]
    fn the_agreement_verdict_must_be_one_passing_verdict_and_every_seat_must_still_pass() {
        let policy = same_subject_policy(&SPINE_SEATS);
        let (claim, subject) = fixture("same_subject_own_records");

        // The agreement did not pass.
        let mut c = claim.clone();
        c.verdicts[0].outcome = GateOutcome::TerminalBreach;
        let f = under(&rerooted(c), &subject, &policy, true);
        assert!(
            f.iter().any(|x| matches!(x, BindingFinding::Decision(DecisionFinding::VerdictNotPass { gate, .. }) if gate == "same_subject")),
            "{f:?}"
        );

        // The agreement verdict twice.
        let mut c = claim.clone();
        c.verdicts.insert(1, claim.verdicts[0].clone());
        let f = under(&rerooted(c), &subject, &policy, true);
        assert!(f.contains(&BindingFinding::AgreementNotRecomputed), "{f:?}");
        assert!(
            f.contains(&BindingFinding::Decision(
                DecisionFinding::DuplicateVerdict("same_subject".into())
            )),
            "{f:?}"
        );

        // The agreement verdict removed, its seat kept.
        let mut c = claim.clone();
        c.verdicts.remove(0);
        let f = under(&rerooted(c), &subject, &policy, true);
        assert!(f.contains(&BindingFinding::AgreementNotRecomputed), "{f:?}");

        // Another seat did not pass, or is unbound: the roster checks still hold.
        let mut c = claim.clone();
        c.verdicts[2].outcome = GateOutcome::Retry;
        let f = under(&rerooted(c), &subject, &policy, true);
        assert!(
            f.iter().any(|x| matches!(x, BindingFinding::Decision(DecisionFinding::VerdictNotPass { gate, .. }) if gate == "judge")),
            "{f:?}"
        );
        let mut c = claim.clone();
        c.verdicts[1].digest = String::new();
        let f = under(&rerooted(c), &subject, &policy, true);
        assert!(
            f.contains(&BindingFinding::Decision(DecisionFinding::VerdictUnbound(
                "door".into()
            ))),
            "{f:?}"
        );

        // The alpha agreement placed after the omega seat.
        let mut c = claim.clone();
        let agreement = c.verdicts.remove(0);
        c.verdicts.push(agreement);
        let f = under(&rerooted(c), &subject, &policy, true);
        assert!(
            f.contains(&BindingFinding::Decision(DecisionFinding::OmegaBeforeAlpha)),
            "{f:?}"
        );
    }
}
