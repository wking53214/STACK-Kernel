# Lending readiness checklist

Status: draft, 2026-12-05. Vertical: mortgage and consumer lending (Reg B). Written from the repositories, not from a lender.

What a lender's reviewer will ask is from general knowledge of vendor-risk reviews. It is not taken from any specific lender's questionnaire, and the first real lender's questionnaire replaces it. What exists is from the repositories.

Labels. HAVE: built and checked. PARTIAL: some of it. MISSING: not there. UNKNOWN: not checked. INSPECTED: read in the source or docs named. EXECUTED: a program ran and produced the result. "Blocks" says whether it stands in the way of a pilot or only of production.

## 1. Assurance a buyer asks for

| Area | What exists | Status | Blocks |
|---|---|---|---|
| Independent security review or penetration test | None. SIGNET's README says no second person has reviewed it. | MISSING | production |
| SOC 2 Type II or equivalent attestation | None. It needs an operating organization and months of evidence, not code. | MISSING | production |
| Legal review of the fair-lending logic | The Reg B lens exists (`sentinel_os/regulatory_cassettes/cfpb_reg_b.py`, INSPECTED). The BISG demographic estimator is "RESEARCH MODE ONLY. IP/privacy attorney review pending before any production use" (`sentinel_os/obligation_sweep.py:77`, INSPECTED). Whether the Reg B lens itself has had legal review is not recorded. | PARTIAL | pilot, for anything using BISG |
| Decision and model documentation: what it decides, its limits, validation evidence | READMEs, COMPLIANCE.md and tests describe behavior. No validation report for lending decisions. | PARTIAL | pilot |

## 2. Access and keys

| Area | What exists | Status | Blocks |
|---|---|---|---|
| Who may run what | Signed capabilities with scope, one-time use, expiry and revocation (`stack-authority`, INSPECTED). Revocation mid-run kills the worker (`stack-admission/tests/revocation_real_worker.rs`, EXECUTED). | HAVE | |
| Work runs isolated | Production kernel accepts only the supervised, sandboxed worker (PR #107, EXECUTED). Linux only. | HAVE | |
| Receipt signing key kept out of the kernel | The kernel signs through SIGNET and checks every signature (PR #108, EXECUTED against a stand-in server; the signing bytes were checked once against the real SIGNET). | HAVE | |
| SIGNET's own keys | Files on disk. Root, or anyone who takes over SIGNET's account, can read them. A device that cannot export keys is "the fix and is not here" (SIGNET README, INSPECTED). | PARTIAL | production |
| Capability issuer key | No issuer service, no production signer, no requester authentication (`docs/issuer-requirements.md`, INSPECTED). Who generates, holds and rotates that key is undecided. | MISSING | pilot |
| Lost or stolen key runbook | `SIGNET/docs/KEY_RECOVERY_v1.md`, rehearsed by `tests/test_key_recovery.py` per SIGNET's README (not run here). | HAVE | |

## 3. Audit trail

| Area | What exists | Status | Blocks |
|---|---|---|---|
| Tamper-evident record of each decision | Hash-chained, signed receipts with an independent verifier (`stack-receipt`, EXECUTED). | HAVE | |
| Check against the signer's own log | `stack_signet_signer::reconcile` (PR #109, EXECUTED). A library only, no command-line tool yet. | PARTIAL | |
| History that survives a full rewrite | The mechanism is built (`signet_anchor`). Its protected home is not set up, so today it protects nothing (SIGNET README, INSPECTED). | PARTIAL | production |
| Retention and deletion policy | None written. SIGNET's log holds digests only, never the bytes signed (INSPECTED). | MISSING | pilot |

## 4. How it is built

| Area | What exists | Status | Blocks |
|---|---|---|---|
| Automated tests and lint | STACK-Kernel CI runs the Rust and C++ tests and clippy with warnings denied. sentinel_os CI runs ruff, bandit, gitleaks and pip-audit (workflow files, INSPECTED). | HAVE | |
| Dependency vulnerability scan for the Rust code | No `cargo audit` or `cargo deny`, no Dependabot (INSPECTED). | MISSING | pilot |
| Software bill of materials | None. | MISSING | pilot |
| Code review by a second person | One maintainer. | PARTIAL | production |
| Vulnerability disclosure policy | `sentinel_os/SECURITY.md` exists. STACK-Kernel and SIGNET have none. | PARTIAL | pilot |
| Supply chain | `signet-client` is pinned to one exact SIGNET commit, and CI builds with `--locked` (INSPECTED). | HAVE | |

## 5. Running it

| Area | What exists | Status | Blocks |
|---|---|---|---|
| Install guide, supported platforms, versions | None. Linux only. Needs Rust 1.95 or newer, C++23, CMake 3.22 or newer, Postgres and Redis for sentinel_os. | MISSING | pilot |
| Availability | A SIGNET outage is a kernel outage, by design. No high-availability setup. | PARTIAL | production |
| Backup, restore and disaster recovery | `test_restore_drill` exists in the sentinel_os repository at `sentinel_os/test_twin_live.py` (name INSPECTED; it did not run in this environment). No written plan. | PARTIAL | production |
| Incident response plan | None. | MISSING | pilot |
| Support terms and boundaries | None. | MISSING | pilot |

## 6. Data

| Area | What exists | Status | Blocks |
|---|---|---|---|
| A map of what customer data enters receipts, ledgers and logs | None. Without it the privacy questions (for example under GLBA) cannot be answered. | MISSING | pilot |
| Encryption of stored data | sentinel_os keeps encrypted twin copies. It notes that twin encryption is not deletion on request (README, INSPECTED). | PARTIAL | pilot |

## What stands in the way

Of a pilot: the capability issuer key, a data map, an install guide, a retention policy, an incident plan, support terms, a dependency scan and SBOM, disclosure policies for the other two repos, and clarity on legal review for the fair-lending parts. Each is days of work, not months, except the issuer key, which needs a design decision.

Of production: an outside security review, SOC 2, key custody in a device that cannot export keys, the outside anchor, a second reviewer, and a tested disaster-recovery plan.

## How to use this

The first lender's actual questionnaire replaces section headings and wording here. Keep the labels. Do not mark a line HAVE without naming the test or file that shows it.
