# First lending operation: a fair-lending exception

Status: design, 2026-12-05, with the first part built the same day (see "Build steps"). The operation, its record and the lender's receipt check exist in `crates/stack-lending-exception` and are tested against the real kernel. The issuer side is built in the HUMANITY issuer (see steps 2, 4 and 5). Names are now fixed in that crate.

## Decisions recorded

- Owner decision 2026-12-05: the customer operates the issuer, its key lives in SIGNET under an approval rule, and human approvers sign off. See `docs/issuer-requirements.md`, section 5.
- Owner decision 2026-12-05: the first action STACK authorizes in the lending vertical is a policy exception, overriding a fair-lending flag.

## What the kernel can and cannot do for this

The kernel does not perform the override. The kernel's worker runs in a sealed sandbox that is killed if it opens a file or a network connection (`cpp/CONTAINMENT.md`, INSPECTED). The production worker set is also fixed: seven built-in test programs, no argument delivery, no real worker programs (`crates/stack-admission/README.md`, "Limits", INSPECTED). So for this operation the worker is a placeholder (`ReturnBytes`), and the kernel's job is the evidence:

- it refuses to run without a capability signed by the issuer, and the issuer signs only after enough approvers have signed what will run;
- the capability binds a digest of the exact arguments (a `stack-capability/2` capability with `require_execution_binding`), so the receipt shows what was approved;
- the receipt is signed through SIGNET and can be reconciled against SIGNET's log.

What the receipt proves: the kernel admitted this exact exception record at this time, under a capability whose issuer signed it. The issuer is meant to sign only after the required approvers have signed, but the receipt does not name the approvers. It records the capability's id, digest and issuer; the approvers are recorded by the issuer and, when the issuer signs through SIGNET, in SIGNET's log, and are joined to the receipt through the capability. What it does not prove: that the override was applied, or that the reasons given are true. The arguments and resource "must not be read as what the worker acted on" (admission README). The lender's own system applies the override, and checks the receipt first.

## Proposed operation

- Operation name: `fair_lending.exception`, mapped in `KernelPolicy.operations` to the `ReturnBytes` worker.
- Resource: `/fair-lending/exceptions/<application-digest>`.
- Arguments (JSON object, digests and codes only, no personal data): `application_digest`, `flag_code` (the Reg B lens finding being overridden), `reason_digest`, `requested_by`. The lender keeps the plaintext reason; the receipt holds only its digest.
- Treated as irreversible: two or more distinct approvers and a settling window before the capability becomes valid (the issuer's `irreversible_quorum` is at least 2; the defaults for lifetime and settling window are in HUMANITY `issuer/src/lib.rs`, INSPECTED).
- One-time use: `require_one_time_capabilities` on, and `refuse_arguments` off for this operation only, since the arguments are the point.

## Flow

1. The Reg B lens flags a decision. The lender's system builds the exception record and computes its digests.
2. The requester asks the issuer for a capability for that exact record. At least two assigned approvers each sign what will run.
3. The issuer signs through SIGNET, which signs only for a purpose whose approval rule is met.
4. The kernel authorizes, records the write-ahead receipt, runs the placeholder worker, and records the terminal receipt, each signed through SIGNET.
5. The lender's system verifies the receipt (signature, approvers, argument digest equals its own copy) and only then applies the override.
6. Reconciliation compares the receipts with SIGNET's log, and the issuance record with the use store.

## Open questions for the owner

- Approvers by role: **decided 2026-12-09.** Compliance staff only, from a named list, independent of the application's chain, with named alternates and no emergency bypass. The requester never approves. See `docs/lending-approver-roles.md`. The people themselves are the lender's to name.
- Settling window: **decided 2026-12-05**, one hour.
- `flag_code` format: **decided 2026-12-11**. It is the Reg B lens finding's `check` and `classification` joined with a dot (for example `statistical_outcome_equity_four_fifths.four_fifths_adverse_impact`). The lens exposes both on every `RegulatoryFinding` (`sentinel_os/regulatory_cassette_interface.py`) and has no single code field, so the lender's side builds the code from the finding and does not type it. The kernel checks shape only (letters, digits, dot, underscore, hyphen). Some real pairings pass 64 bytes, so `flag_code` allows 96; other identifiers stay at 64. A mistyped but well-formed code is accepted, and a lens rename changes the code, so the lender should build it from the lens output.
- Retention: **decided 2026-12-11**. A minimum of 25 months with the lender free to set longer (the figure is unverified against the current rule text and is for the lender's compliance team to confirm), owned by the lender's compliance officer, with archives kept where the writing system cannot rewrite them. No software enforces the period, and no archive or rotation tool exists yet. See `docs/retention-policy-draft.md`.
- Is a version of this needed for the reversible case (one approver)?

## Not covered

Approver identity (approvers are public keys, no identity proofing); a real worker; argument delivery; the lender's side of verification, which is a small library and has not been written; legal review of the exception policy itself.

## Build steps, in order

1. Define the operation and arguments, with tests that run the real kernel. **Done, with one difference from the plan.** `stack-lending-exception` defines the operation, resource, worker and record, and six end-to-end tests run the real kernel, pipeline, stores and worker: an exact record is admitted and recorded; a changed record, a missing one, another application, a second use and an unlisted operation are each refused for the right reason. The capability in those tests is issued by the test fixture's key, **not** by `stack-issuer`, so the real issuer library has not yet been exercised on this operation.
2. Configure the SIGNET purpose and approval rule, and run the whole flow against the real SIGNET. **Done in the HUMANITY issuer** (its `tests/signet.rs`, HUMANITY PR #29): a real SIGNET process with an approval rule signs only after the one hour window, the real kernel runs the slip once, and SIGNET refuses stale approvals. The approvers in those tests are fixture keys, not people.
3. Write the receipt-verification check the lender's system runs before applying an override. **Done.** `verify_exception` verifies the log against keys and expectations the lender holds, requires a matching attempt that completed cleanly, and returns the authorizing capability. Seven end-to-end tests, including a tampered log, untrusted keys, an unexpected kernel, a different record, a refused request and a crashed worker.
4. Add the issuance-versus-use reconciliation. **Done.** `issued_from_record`, `used_from_receipts` and `reconcile_issuance` in `stack-lending-exception` compare the issuer's record with the capabilities the kernel authorized. A capability used but never recorded, a digest that differs, and a capability used twice are alarms; a slip issued and not used is information. It reads the HUMANITY issuer's record line as text and verifies the receipt log first. It does not yet run on a schedule or alert anyone.
5. Exercise an issuer and the approval rule on this operation, so the capability is issued the way a deployment would issue it. **Done in the HUMANITY issuer** (`Catalogue::fair_lending`, HUMANITY PR #28 merged and #29): two approvers, a one hour window, the requester excluded, no reversible variant. This crate's own `stack-issuer` was not exercised, and the HUMANITY issuer is pinned to an older kernel commit. Still open: the role list, the `flag_code` format, retention.
