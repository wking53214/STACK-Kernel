# Lending exceptions: who may approve

Status: owner decisions of 2026-12-09, written as a template the lender fills in. This product is customer-run, so the lender names the people. This file fixes the roles and the rules, and says which rules the software enforces and which the lender must enforce.

Read with `docs/lending-first-operation.md` (the operation) and `docs/issuer-requirements.md` (the issuer).

## Decisions

1. **Eligible roles: compliance staff only, from a named list.** A person may hold an approver key only if the lender has written their name, role and key on the registry below.
2. **Independence: outside the application's own chain.** Neither approver may have originated, processed, underwritten, priced or managed the loan, and neither may be the requester. This adds to the earlier rule that the requester never approves.
3. **Absence: named alternates, no emergency bypass.** Each role has a named alternate who holds a key under the same rules. If nobody eligible is free, the exception waits. There is no single-approver emergency path.
4. Carried over from 2026-12-05: two distinct approvers, a one hour settling window, one-time capability, no reversible variant.

## Roles the lender may list

These are the titles that qualify. A lender with different titles lists the closest equivalents in its compliance function and nothing outside it.

| Role | Notes |
|---|---|
| Chief Compliance Officer | |
| Fair Lending Officer | The natural lead approver |
| Compliance Officer or Manager | Fair lending, consumer compliance or regulatory compliance |
| Compliance Analyst | Only if the lender's policy lets analysts approve exceptions |
| Named alternate | A person in one of the roles above, listed as the alternate for a named holder |

Sales, origination, processing, underwriting, pricing, credit risk and operations roles are not eligible. Legal counsel is not eligible under this decision. Adding either group needs a new owner decision.

## Registry (the lender fills this in)

| Role | Person | Alternate for | Key fingerprint | Added on | Added by |
|---|---|---|---|---|---|
| | | | | | |

The key fingerprint is the label the issuer registers (`register_approver`). The registry must hold at least two eligible people for the operation to work at all. Three or more is strongly advised, because the independence rule removes anyone in a given application's chain, and two people can be removed by one application. This is advice. The software does not require three.

## What the software enforces, and what the lender must do

| Rule | Enforced by | Notes |
|---|---|---|
| Two distinct approvers must sign the exact record | Issuer, and SIGNET's approval rule | Quorum is checked in both |
| Only registered keys count; a revoked key is refused | Issuer | Revoking lists the slips that relied on that key |
| One hour settling window, one-time slip | Issuer and kernel | |
| Requester and chain excluded | Issuer, if the lender passes the keys | `Issuer::prepare_excluding(request, assigned, excluded)` refuses if any assigned approver is in `excluded`. The lender passes the keys of the requester and of everyone in the application's chain who holds an approver key |
| Who holds a key, and that the holder is a compliance person | **The lender** | The issuer sees public keys only. It cannot tell whose key it is |
| The chain list for each application is complete and true | **The lender** | If the lender leaves someone out, the check cannot catch it |
| Keeping non-compliance staff off the registry | **The lender** | Keys outside the registry are refused. Keys on it are trusted |
| Alternates hold keys under the same rules | **The lender** | An alternate is just another registered key |

## Changing the registry

Adding or removing a person is a change to who can authorize overrides, so it needs a record: who, when, who approved the change. The issuer records `register_approver` and `revoke_approver` in its issuance record. The lender should keep its own sign-off for each change. A person who leaves the compliance function should be revoked promptly.

## Not decided here

The `flag_code` format was decided 2026-12-11 (see `docs/lending-first-operation.md`); retention was decided 2026-12-11 (see `docs/retention-policy-draft.md`). The people and keys themselves are the lender's, and every approval run so far used fixture keys, not real people.
