# Retention policy (draft)

Status: draft, 2026-12-05. Owner decisions for lending recorded 2026-12-11 (see the end of this file). This is a starting point for a lender to adopt or change, not legal advice. How long records must be kept is the lender's decision, made with its compliance team. Where this document names a rule from outside the repository it is from general knowledge and has not been checked against the current text.

## What the kernel keeps

| Record | Where | What is in it | Behaviour at its limits (INSPECTED unless noted) |
|---|---|---|---|
| Receipts | the receipt log file | Signed, hash-chained records of each decision: kernel and execution ids, the operation and resource named, digests, outcome, time | Append-only. A file over 1 GiB cannot be opened (`crates/stack-receipt/src/log.rs`, `MAX_LOG_BYTES`). No rotation or archive code exists. What an append does as the file nears the cap was not tested. |
| One-time-use record | the use store file | Which capabilities have been used, with their expiry | Append-only and never compacted. Expired entries stay in the file; only the in-memory index forgets them. A fresh file is safe only once every entry in the old one has expired (`crates/stack-authority/src/file_store.rs`). Default index capacity is 1,048,576 entries. What happens at capacity was not checked. |
| Replay record | the replay store | Which sealed requests have been seen | A durable store plus an in-memory cache (default 65,536, ceiling 4,194,304). Eviction from the cache does not reopen a replay (`crates/stack-trident/src/config.rs`). |
| Revocation list | memory only | Which capabilities and keys are withdrawn | Not persisted. It must be reloaded from the operator's own source at every start (`docs/issuer-requirements.md`, R-13). |
| Signer log | SIGNET's log | One line per signature and per refusal, with digests of what was signed, never the bytes | Optional size-based rotation into sealed segments. Moving or deleting segments is not supported: SIGNET's `verify-log` and the anchor refuse such a log (SIGNET README). |
| Issuance record | the issuer | Who requested and approved each capability | Not built (`docs/issuer-requirements.md`, R-16). |

## What this means

- **Deleting is not what these files do.** They are built to show tampering, so removing parts of them is indistinguishable from tampering. Retention here means deciding when to archive a whole file, and starting a new one at a defined cut point.
- **There is no tool for that cut point yet.** Rotating or archiving the receipt log without breaking its chain is not built. This is an engineering gap, not just a policy choice.
- **The receipt log has a hard size.** At 1 GiB it cannot be opened. A lender must watch its size, and the cut-point tool must exist before a long-running deployment reaches it.

## Proposed rules, for the lender to decide

1. **Keep every record at least as long as the longest rule that applies to the decision it records.** For fair-lending records, Regulation B is understood to require keeping application records for 25 months after notice of action for consumer credit. Confirm this, and any mortgage rules, with compliance. The lender sets the figure.
2. **Archive whole files, never edit them.** Archive a receipt log together with the matching SIGNET log segments and a published checkpoint, so the pair can be checked later.
3. **Keep personal data out of the records.** Names, account numbers and free text do not belong in operation names, resource paths or arguments. Use opaque identifiers. The lender's own system holds the plaintext.
4. **Use keyed or salted digests, not bare hashes, for anything an attacker could guess.** A hash of a low-entropy value, such as a number with a fixed format, can be reversed by trying every value.
5. **Deletion requests are handled in the lender's own system.** The kernel's records hold identifiers and digests only, so honoring a request means deleting the plaintext there. Whether a surviving digest is still personal data is a legal question for the lender.
6. **Reload the revocation list at every start from a source the lender keeps for as long as it keeps the capabilities.**

## Decisions this needs from the lender

- The retention period for exception and decision records, and who owns the answer.
- Where archives go and who may read them.
- How file size is watched, and who acts on it.
- Whether archives are kept in a place the writer cannot rewrite.

## Owner decisions, 2026-12-11 (lending)

- **Period:** a minimum of 25 months for exception and decision records, with the lender free to set longer (for mortgage rules, legal holds or its own policy). The 25 month figure is from general knowledge of Regulation B and has not been checked against the current rule text. The lender and its compliance team confirm it before relying on it. The kernel enforces no period, so this is a rule for the deployment, not something the software checks.
- **Owner:** the lender's compliance officer owns the retention answer, the same function that holds the approver list (`docs/lending-approver-roles.md`).
- **Archive location:** archives must be kept where the system that wrote them cannot rewrite them (write-once or separately controlled storage), with a published checkpoint so tampering would show. This is a deployment requirement. There is no archive or rotation tool yet, so nothing in the software does it today.
- **Still open:** where archives go and who may read them, and how file size is watched and who acts on it.

## Not covered

Backups and restore, legal holds, and what a regulator or auditor may ask to see. These are not written yet.
