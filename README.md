# ≡TACK Kernel

Reference implementation of the ≡TACK governance kernel: Rust crates and C++23 headers that run in user space. It is **not an operating-system kernel** and is not loaded into one. Repository name: STACK-Kernel. The manual is in `manual/`.

**What counts as the kernel (owner confirmation, 2026-11-30).** The enforcement core is built and tested: `stack-admission` depends on `stack-authority`, `stack-receipt`, `stack-ffi` and `stack-trident` (`stack-sentinel` is a test-only dev-dependency, unused in its `src/`), and `stack-issuer` builds on `stack-admission`. `stack-signet-signer` and `stack-lending-exception` are also test-only dev-dependencies of `stack-admission`, used by its end-to-end tests; `stack-lending-exception` itself depends on `stack-admission`. Together with the supervised C++ worker, that is the kernel's working core. Ten other crates are not dependencies of the admission path: `stack-inlet`, `stack-minotaur`, `stack-greenwave`, `stack-transmission`, `stack-bumpers`, `stack-p3-2` and the four `stack-anc-*` crates (the harness crate is test tooling). For `stack-inlet`, `stack-minotaur`, `stack-bumpers`, `stack-greenwave` and `stack-transmission`, the only use outside their own crate is one harness test that checks their `GateOutcome` spellings; their own tests are their only other users ([`docs/core-crate-usage-audit.md`](docs/core-crate-usage-audit.md), 2026-12-01). The six-component design is therefore only partly integrated, and `stack-trident` is in the admission path while still carrying a "new design" note.

**Commercial intent (owner statement, 2026-11-30).** ≡TACK, also written STACK, is intended as a commercial product. This repository documents no production customer, and the status below stands.

Status: experiment. Last checked 2026-11-19 at commit `4d2287d`; the repository has moved on since (57 commits to `9620393` on 2026-12-09) and that check was not repeated. License: Apache-2.0 (`LICENSE`). Prerequisites: Linux (seccomp, POSIX timers and `pidfd` are used), Rust 1.95 or newer, and for the C++ layer CMake 3.22 or newer, a C++23 compiler (`-fno-exceptions -fno-rtti`, plus `-mavx2` on x86_64) and Catch2 3, which the C++ build requires (`find_package(Catch2 REQUIRED)`). The C++ build and test commands are in `cpp/README.md`. The C++ headers carry syscall tables for x86_64 and aarch64 (INSPECTED); only x86_64 has been built and run, and no aarch64 build has been done (`cpp/README.md`, `docs/INSTALL.md`).

Contents: [Role Within ≡TACK](#role-within-tack), [Security notes](#security-notes), [What is here](#what-is-here), [Build and test](#build-and-test) (CI jobs are listed at its end), [Design analogy: the flywheel](#design-analogy-the-flywheel-intended-not-implemented-as-described), [Timing residual](#timing-residual-anc-strategy-1), [Known state](#known-state), [Documentation index](#documentation-index).

## Role Within ≡TACK

- **What it is.** The enforcement-side reference code: an admission chain (a CNS decision and a capability in, a signed receipt out), a verify-only authorization boundary, receipts with an independent verifier, and a supervised worker that runs a payload under limits.
- **What it owns.** Recomputing the subject digest and decision root, checking a capability against its own trust set, one-time use, write-ahead receipts, and running a worker (the supervised C++ path) under a deadline and a seccomp filter.
- **What it contributes.** The part of ≡TACK that decides whether a signed capability may run and records what happened.
- **What it does not own.** The gate vocabulary and digest definition (CNS); deciding that a human approved (HUMANITY's issuer, which signs before the kernel sees anything); a production issuer or signing key (none exists here: tests use fixture keys derived from public labels); custody of the long-term ledger (sentinel_os; this repo holds the Rust verifier); authentication of a person (a shared key proves possession, not a person).
- **Depends on.** The CNS gate contract (`cns/gate.py`), held to CNS's own digest vectors by `stack-sentinel`'s `cns_vectors` test. SIGNET's `signet-client` crate, pinned by git rev `5ccad9c` in `crates/stack-signet-signer/Cargo.toml`. sentinel_os's Python verifier (`tools/verify_receipts.py`, checked out at `280a29f`), used only by the CI `crosscheck` job. `stack-p3-2` reads per-agent limits over plain HTTP from the governance service in the experimental repository (`scripts/adjudication_server.py`; see `crates/stack-p3-2/src/governed_limits.rs`).
- **Depended on by.** `HUMANITY/issuer` pins this repo's crates at commit `ca42419` (INSPECTED in its `Cargo.toml` through the GitHub API, 2026-12-10). CNS's `.github/workflows/links.yml` job `kernel-digest` clones this repo, puts CNS's digest files over the vendored copies and runs `cargo test -p stack-sentinel --test cns_vectors` and `-p stack-trident --test cns_digest`. Other consumers: UNKNOWN. Inside this workspace, `stack-issuer` and `stack-lending-exception` depend on `stack-admission`.
- **Verified versus declared.** Verified by tests that ran in this check: see "Build and test". Declared only: the flywheel below (trap logs feeding tighter boundaries), the `trap_events` table and Q1 to Q6 analyses, and any production deployment.
- **Governance and control design.** The kernel does not trust a CNS PASS, a matching digest or a decision's HMAC as permission. Permission exists only as an `AuthorizedAction` made by `Authority::authorize`. Evaluation, authorization and enforcement are separate steps here; the issuer that signs is outside this repo.

## Security notes

- The Rust admission pipeline accepts only the supervised worker (`Parts.executor` is a `SandboxedExecutor`; see the CHANGELOG). Isolation exists only in that path (`SupervisedExecutor::RunWorker`, fork and exec of a separate program under rlimits, a strict seccomp filter and a SIGKILL deadline). The in-process path (`GovernedMinotaurHost`) uses a cooperative deadline that does not stop a payload. See `cpp/CONTAINMENT.md`.
- `stack_audit.hpp` is telemetry. Its "HMAC" is an XOR placeholder stated as such in the source. It is not a receipt. Receipts are in `stack-receipt`.
- `stack_arena.hpp` is a fixed-size arena with a generation counter. Its header says reuse is not isolation.
- Failure behavior: the admission stages refuse on failure and record where a log is reachable (`crates/stack-admission/README.md`, section 1). A kernel killed during execution leaves an incomplete record (tested).
- Out of model: a kernel bug in seccomp, side channels, and a payload that runs legitimately for the whole deadline.
- In-process code is not contained. `AuthorizedAction` is `Clone`, and code in the same process that holds one or builds its own `Authority` can start a worker with no receipt records; the raw C symbols accept any non-zero digest. This is an anti-misuse boundary, not a defence against hostile in-process code (`crates/stack-admission/README.md`, the non-guarantee after the claims table).
- The `test-executors` feature (`stack-admission`) and the `test-signers` feature (`stack-receipt`) exist for this repository's own tests. Enabling either in a shipped build brings back an unsandboxed executor or an in-process receipt key (`CHANGELOG.md`). Never enable them outside tests.
- `SECURITY.md` says how to report a vulnerability. `cargo audit` accepts one advisory, RUSTSEC-2026-0620 (curve25519-dalek), with the reasons in `.cargo/audit.toml`.

## What is here

| Crate | Component |
|---|---|
| `stack-inlet` | 1. Inlet Winnowing Filter (UTF-8 + Unicode validation) |
| `stack-trident` | 2. Inter-Agent Trident (shared-key HMAC envelope verification; new design, not running anywhere yet) |
| `stack-minotaur` | 3. Minotaur String (recursion depth + cycle detection) |
| `stack-greenwave` | 4. Green Wave Routing (fair scheduling + deterministic dispatch) |
| `stack-transmission` | 5. Transmission Queue (worker pool coordination) |
| `stack-sentinel` | 6. Sentinel Hash-Chain (Rust verifier; ledger in sentinel_os) |
| `stack-p3-2` | P3.2 Hard Preemption (hybrid boundary model + trap logging; a cooperative flag check, not enforcement; demonstration only, its lists have no bound); its governed-limits reader reaches `stack-admission` through `stack-governed-deadline` |
| `stack-governed-deadline` | Joins that reader to the kernel: a run's deadline may be shortened by the governance service, never lengthened. Off unless an operator turns it on. Its program `stack-deadline-report` tells the service what really happened to those runs |
| `stack-anc-ceiling` | ANC strategy 1: deterministic ceiling padding |
| `stack-anc-adaptive` | ANC strategy 2: adaptive rolling-average blinding |
| `stack-anc-pipeline` | ANC strategy 3: instruction-level pipeline padding |
| `stack-anc-harness` | Timing measurement harness (Welch t-test), test tooling |
| `stack-admission` | End-to-end admission chain: a CNS decision and capability in, a signed receipt out |
| `stack-authority` | Verify-only authorization boundary: capabilities, scope, revocation |
| `stack-receipt` | Execution receipts and their independent verifier |
| `stack-lending-exception` | The first lending operation: a fair-lending exception record, its resource and canonical arguments, and the check a lender runs on a receipt before applying an override |
| `stack-signet-signer` | Signs the kernel's receipts through SIGNET, a separate signer process, so the kernel never holds the receipt key |
| `stack-bumpers` | Elastic Bumpers: a new design, see the crate's own status note |
| `stack-issuer` | Capability issuer as a library. Holds no key, runs no service. See the crate's README. |
| `stack-ffi` | C++/Rust FFI bridge to the containment stack |
| `_warm` | Dependency warm-up crate, not part of the kernel |

Ten of these crates open their own source with a "Status: new design" note: `stack-inlet`, `stack-trident`, `stack-minotaur`, `stack-greenwave`, `stack-transmission`, `stack-bumpers` and the four `stack-anc-*` crates (INSPECTED 2026-11-15). The notes describe reference implementations of components that are not running in any other ≡TACK repository. Read a crate's note before treating its row above as a working part of a deployed system.

C++ headers (a foundation file and kernel layers 2-6) in `cpp/include/`:

| File | Component |
|---|---|
| `stack_kernel.hpp` | Foundation: CNS compatibility layer |
| `posix_deadline_timer_hardened.hpp` | Layer 2: deadline timer that sets a flag read after the payload returns. Does not stop a payload. |
| `stack_kinetic_governor.hpp` | Layer 3: Rate limiting + token bucket |
| `stack_host_binding.hpp` | Layer 4: capability-mask check, per-thread seccomp allowlist, cooperative deadline. Not isolation. |
| `stack_audit.hpp` | Layer 5: audit telemetry ring. The HMAC is an XOR placeholder. Not a receipt. |
| `stack_arena.hpp` | Layer 6: fixed-size arena with a generation counter. Not isolation (see its header). |

`cpp/include/` also holds `stack_run_cancel.hpp` (lets another thread stop a supervised worker in flight) and `stack_supervised_exec.hpp` (supervised execution in a child process). Neither is a numbered layer.

`manual/sections/` holds the manual's sections as markdown. `manual/measurements/`
holds the raw timing runs the ANC sections quote. `manual/review/` holds the
final reviewer's findings. Whether each finding is reflected in the manual has not been checked.

## Build and test

EXECUTED 2026-11-19 at `4d2287d` (Rust 1.97, one pass, Linux): `cargo test -p stack-admission -p stack-authority -p stack-receipt -p stack-sentinel` gave 491 passed, 0 failed, 2 ignored (the same as the 2026-11-15 run at `14b48a0`). Since then `stack-issuer` and `stack-p3-2` changed (receipt verifier and caps; class-aware deadlines and an opt-in restart snapshot); those two crates were not run in this check, and the statements above about the issuer (a library, no key, no service) and about the host layers were re-read against the new code (INSPECTED 2026-11-19; the C++ headers are unchanged since `14b48a0`). That is four crates, not the workspace. The other crates, clippy and the C++ build and `ctest` were not run in that local check; CI runs them (see "CI jobs"). A passing test shows the tested behavior holds. It is not universal security.

Rust 1.95 or newer is required (`rust-version` in `Cargo.toml`). The CI `workspace` job (clippy and the workspace tests)
and `loopback-measure.yml` pin Rust 1.99.0; the other CI jobs use the stable toolchain. Most external dependencies come
from the workspace list in `Cargo.toml`. A few crates declare their own external crates in their `Cargo.toml` files:
`stack-p3-2` in its normal dependencies, `stack-signet-signer` (`signet-client` from SIGNET's git repository at a pinned rev), and `stack-ffi` only in its build dependencies (`cc`).

```
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets --no-fail-fast
```

These are the local forms. CI uses `--locked` and runs the workspace tests with the four ANC crates excluded; the ANC crates run in their own release jobs (below).

Some timing tests can fail on a loaded machine, for example `rt_driver_default_config_misses_no_phases`. Rerun a failing test alone before treating it as a regression. The test `shedding_reflects_load_only_for_balanced_dummy` (ANC Strategy 3) records an open finding. It is marked `#[ignore]` (run with `--ignored`) because it asserts a property the brief's design does not have. Measured November 6, 2026 on a 2-vCPU machine: class A was shed more in all 14 runs (sign positive), by about 0.5 to 1.2 percentage points. |t| reached 4.5 in 3 of 14 runs, at 1.5 million probes (6 runs) or 6 million (8 runs). The older notes (8 of 8 detections in the manual; 2 of 2 debug failures) were not reproduced here, and their setup is not recorded. The Summary section lists the open ANC limits.

CI tests the four ANC crates in two jobs, both in release and one test at a
time. `anc` runs every test except the wall-clock ones. It has no `continue-on-error`,
so a failure fails the job; whether that blocks a merge depends on branch protection,
which this review did not check.
`anc-wall-clock` runs exactly the wall-clock ones, named with the reason for
each in `ANC_WALL_CLOCK_TESTS` in `.github/workflows/ci.yml`, on pushes to `main`
and on every pull request. It is marked `continue-on-error` because a shared runner
can fail them with no code change, so read its result before merging ANC
changes. One name in that list, `shedding_reflects_load_only_for_balanced_dummy`, is `#[ignore]`, so the job reports it as ignored and does not run it (job log of run 48410877446). The job's last step, which measures the open-finding tests, is skipped whenever the wall-clock step fails.

Timing measurements need release builds on a quiet machine:

```
cargo run --release -p stack-anc-ceiling --example verify
```

The Rust Sentinel verifier can also be checked against the real Python one. The
cross-check runs both programs as separate processes on the same 211 recorded
cases and fails on any difference that is not listed in the test, or when a
listed difference stops happening. It needs a `sentinel_os` checkout and a
Python with its dependencies, so it is ignored by default:

```
SENTINEL_OS_DIR=/path/to/sentinel_os PYTHON=/path/to/venv/bin/python \
    cargo test -p stack-sentinel --test crosscheck -- --ignored
```

It currently reports one understood difference (an anchor that seals zero rows:
Python says `VERIFIED`, Rust says `TRUNCATED`). The header of
`crates/stack-sentinel/tests/crosscheck.rs` explains the rest.

A second test in the same file, `live_edge_cases_differ_only_as_documented`, feeds both programs twelve hand-built inputs. They agree on six. On the other six Rust is stricter by design: duplicate JSON keys, nesting deeper than 256, a key file over 1 MiB, more than 64 keys, and keys supplied only through the environment.

### CI jobs

`.github/workflows/ci.yml` (INSPECTED 2026-12-09) runs on pushes to `main` and on pull requests, with these jobs: `workspace` (clippy with warnings as errors, pinned to Rust 1.99.0, then the workspace tests without the four ANC crates), `p3-2` (tests `stack-p3-2` and builds its `governed_workload` example), `cns-vectors` (holds `stack-sentinel` to CNS's digest vectors), `crosscheck` (runs the Python and Rust sentinel verifiers on the same inputs), `cpp` (CMake build and `ctest`, with ThreadSanitizer runs), `anc` (the ANC crates, deterministic tests, blocking), `anc-wall-clock` (the ANC wall-clock tests, `continue-on-error`), `audit` (`cargo audit` on `Cargo.lock`) and `sbom` (CycloneDX files uploaded as an artifact). `.github/workflows/loopback-measure.yml` is a manual or branch-only timing run that uploads its results. On `f61de4e` (Actions run 48410877446, 2026-12-09) every job passed, including clippy in `workspace` and `ctest` in `cpp` (25 of 25 tests passed).

### Public interfaces

The entry points a caller uses (INSPECTED 2026-12-09 in each crate's `lib.rs`). `stack-admission`: `Admission::process(envelope_bytes) -> AdmissionResult`, built from `Parts` and a `KernelPolicy`. `stack-authority`: `Authority` with `ActionRequest` in and `AuthorizedAction` out, plus the `Clock`, `UseStore` and `KeyStatusSource` traits and types. `stack-receipt`: the receipt records, the recorder and the independent verifier (`verify_log`, `verify_log_bytes` and `verify_receipt_chain`). `stack-issuer`: `Issuer` with `IssuanceRequest`, and the `Authorizer`, `DecisionVerifier` and `Signer` hooks the deployer supplies. The C++ side is the headers in `cpp/include/` and the worker; `cpp/README.md` has the build commands. Names beyond these are in each crate's `lib.rs`.

## Design analogy: the flywheel (intended, not implemented as described)

≡TACK is built on a core principle: **enforcement is visibility**. Every time a boundary prevents execution (a deadline expires, a quota is exhausted, a capability is denied, memory is exceeded), that enforcement event is not logged and forgotten. Instead, it becomes the signal that tightens the next boundary.

### The River and Its Banks

Imagine a river system where banks are not static walls, but adaptive barriers. Water flows downstream with force. When it hits a bank, erosion patterns form. Over time, those patterns inform where to reinforce the banks. The banks reshape themselves in response to being tested by water. The water reshapes itself in response to the banks constraining it.

Neither the water nor the banks are static. They are in constant conversation.

### Applied to ≡TACK

1. **Payload executes** under the host layers (isolation only on the supervised worker path)
2. **Boundary enforces**: deadline fires, quota exhausted, capability revoked, memory exceeded
3. **Trap event is logged** with full execution context
4. **Sentinel observes** patterns in trap logs and asks: which boundaries catch most, why, in what states?
5. **Boundaries reorganize** based on patterns, such as tighter deadlines for chronic overruns, reduced quotas for quota-busters
6. **Next transaction** loads reorganized boundaries
7. The flywheel turns: **traps → learning → reorganization → tighter boundaries → new traps**

### Technical Realization

| Layer | Role |
|-------|------|
| 1: HardwareClock | Measurement foundation (CPU clock ticks) |
| 2: Preemption | Detects deadline breach (signal-based flag) |
| 3: RateLimiting | Per-domain token bucket (`KineticGovernor`). `GovernedMinotaurHost` takes tokens before a run starts and refuses an empty bucket as rate limited, on the in-process path and on `stack_supervised_run_governed`. It limits how often runs are admitted, not what a run uses. The domain is the caller-supplied `context_id` |
| 4: Orchestration | Composes layers 1 to 3 around a trusted payload (cooperative; not isolation) |
| 5: Audit | Telemetry ring (placeholder MAC) |
| 6: Arena | Fixed-size arena; the header says it is not isolation |
| P3.2: Hard Preemption | Hybrid model: signal sets flag + context-local state → trap events logged for Sentinel (cooperative flag check, not enforcement; not called from `stack-admission`) |

Every enforcement event is a data point. The intended design has Sentinel run offline analysis (Q1-Q6 queries on a `trap_events` table) to identify which boundaries trap most, which agents trigger most traps, and what patterns emerge. Based on patterns, boundaries would be reorganized for the next execution. This repository records `TrapEvent`s in `stack-p3-2`, but it does not implement the table or the Q1-Q6 analyses; those are specified in `manual/sections/p3.2_schema_design.md`.

**Anti-isolation principle**: The system cannot hide enforcement from itself. Enforcement is the primary input to governance learning.

---

## Timing residual (ANC strategy 1)

Open and documented, not eliminated. A caller who can time the padded function directly can detect a small difference between the two secret-dependent paths in minutes (measured November 2026). The per-source guard that limits the damage is a library module and is not wired into any service. Two cropped-percentile checks are recorded as open findings (the fast lane, and the padded leaky validator) and are ignored by default. The loopback harnesses used for the measurements are not committed, so those numbers cannot be reproduced from this repository. A related harness is committed (`crates/stack-anc-harness/examples/loopback_four_conn.rs`, run by `.github/workflows/loopback-measure.yml`), but it measures the unpadded `leaky_validate` and `ct_validate` victims, not `stack-anc-ceiling`. Anyone deploying `stack-anc-ceiling` in front of an untrusted network must wire in the guard, set its limits from the legitimate failure rate, and monitor overrun and refusal counts. The full record (measurements, attacker-cost estimates, what was tried and what is not claimed) was the README section "Accepted timing residual (ANC strategy 1)", which is in git history at commit `4d2287d` (`git show 4d2287d:README.md`). It is restored verbatim as [`docs/anc-ceiling-residual.md`](docs/anc-ceiling-residual.md). Some numbers in `manual/sections/anc_ceiling.md` are older than that record.

## Known state

- Defect-fixing phase recorded as complete on October 2, 2026 (historical)
  - All six layers + P3.2 hardened, per the completion log
  - 15 architectural defects and 6 red-team passes, per the completion log (counts not re-verified in November 2026)
  - Not every test passes on every run. The ANC wall-clock job is non-blocking; it failed on `9620393` (run 47720624515) and passed on `f61de4e` (run 48410877446). The ANC timing tests fail under load, and one fails in debug builds (see above)
  - See `manual/ELEGANT_COMPLETION_LOG.md` for details
- ANC timing-sensitive tests may fail under load
  - Run on idle machine for reliable results
  - Strategy 1 (`rt04`) and Green Wave driver tests affected
- ANC cannot make timing difference zero mathematically
  - See "Timing residual (ANC strategy 1)" above for the measured residual and its limits (open for direct callers)
  - Manual's ANC section explains signal detection limits

## Documentation index

In `docs/`: `INSTALL.md` (install and build, written 2026-12-05), `cns-digest-contract.md` (the `cns-digest/1` subject digest), `cns-kernel-integration.md` (the CNS and kernel integration specification), `core-crate-usage-audit.md` (which crates are used where), `anc-ceiling-residual.md` (the ANC strategy 1 timing residual record, restored from `4d2287d`), `issuer-requirements.md` (requirements for a real capability issuer), `lending-first-operation.md` and `lending-readiness.md` (the first lending operation and its checklist), `lending-approver-roles.md` (who may approve a lending exception), and `retention-policy-draft.md` (a draft). Also: `CHANGELOG.md`, `SECURITY.md`, `cpp/README.md`, `cpp/CONTAINMENT.md`, and the manual in `manual/`.

Maintainer: William N. King.
