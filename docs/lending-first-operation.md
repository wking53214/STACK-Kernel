# First lending operation: a fair-lending exception

Status: draft design, 2026-12-05. Nothing in this document is built. Names below are proposals.

## Decisions recorded

- Owner decision 2026-12-05: the customer operates the issuer, its key lives in SIGNET under an approval rule, and human approvers sign off. See `docs/issuer-requirements.md`, section 5.
- Owner decision 2026-12-05: the first action STACK authorizes in the lending vertical is a policy exception, overriding a fair-lending flag.

## What the kernel can and cannot do for this

The kernel does not perform the override. The kernel's worker runs in a sealed sandbox that is killed if it opens a file or a network connection (`cpp/CONTAINMENT.md`, INSPECTED). The production worker set is also fixed: seven built-in test programs, no argument delivery, no real worker programs (`crates/stack-admission/README.md`, "Limits", INSPECTED). So for this operation the worker is a placeholder (`ReturnBytes`), and the kernel's job is the evidence:

- it refuses to run without a capability signed by the issuer, and the issuer signs only after enough approvers have signed what will run;
- the capability binds a digest of the exact arguments (a `stack-capability/2` capability with `require_execution_binding`), so the receipt shows what was approved;
- the receipt is signed through SIGNET and can be reconciled against SIGNET's log.

What the receipt proves: these approvers authorized this exact exception record at this time, and the kernel admitted it. What it does not prove: that the override was applied, or that the reasons given are true. The arguments and resource "must not be read as what the worker acted on" (admission README). The lender's own system applies the override, and checks the receipt first.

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

- Who are the approvers by role, and how many are registered? Can the requester also approve?
- How long is the settling window for a lender?
- What is the format of `flag_code`, and where does the lens expose it?
- Retention: how long are exception records and receipts kept, and where?
- Is a version of this needed for the reversible case (one approver)?

## Not covered

Approver identity (approvers are public keys, no identity proofing); a real worker; argument delivery; the lender's side of verification, which is a small library and has not been written; legal review of the exception policy itself.

## Build steps, in order

1. Define the operation and arguments, with tests that run the real kernel and the real issuer library.
2. Configure the SIGNET purpose and approval rule, and run the whole flow against the real SIGNET.
3. Write the receipt-verification snippet the lender's system runs before applying an override.
4. Add the issuance-versus-use reconciliation.
