# Security policy

Status: draft, 2026-12-05. This repository is an experiment with one maintainer (see the README). Read this with the README's "Security notes" and the Limits sections, which list known gaps in plain terms.

## Reporting a vulnerability

Please report privately. Do not put exploit details in a public issue or pull request.

- Use GitHub's private form: the "Report a vulnerability" button on this repository's Security tab.
- If that button is not shown, open a public issue titled "security contact request" with **no technical details**, and a private channel will be arranged.

Useful in a report: the commit you tested, what you did, what you expected, what happened, and whether it needs a particular configuration.

## What is in scope

- The Rust crates in `crates/` and the C++ code in `cpp/`, including the sandboxed worker and its seccomp filter.
- The admission pipeline, capability checking, receipts and their verifier, and the signer plug-in (`stack-signet-signer`).

Out of scope here, and reported to their own repositories: SIGNET (the separate signer), sentinel_os, and the other repositories this one depends on.

Findings the README already lists as known limits are not new reports. A way around a limit it claims to hold is.

## What to expect

There is one maintainer and no service level. No response time is promised. Reports are read, reproduced where possible, and fixed in the order of how much of the kernel's claims they break. Fixes land on `main`, with a CHANGELOG note that says what was wrong and what the fix does not cover. There are no release tags, so there are no supported versions other than `main`.

If a report is valid you will be told, and credited in the CHANGELOG unless you ask not to be.

## Dependencies

Rust dependencies are pinned by `Cargo.lock`, and CI builds with `--locked`. `stack-signet-signer` depends on SIGNET's Rust client at one exact commit. CI runs `cargo audit` (RustSec advisories) on every push and pull request, and builds a software bill of materials (CycloneDX, one file per crate) as an artifact. A vulnerability fails the job; warnings do not. One advisory is accepted for now, with its reasons in `.cargo/audit.toml`: RUSTSEC-2026-0620, a bug in `curve25519-dalek` 4.1.3's AVX-512 backend. That backend is compiled in only with a **nightly** compiler on a CPU with avx512ifma and avx512vl, so **build on stable Rust**, and do not build this code with nightly on an AVX-512 machine until `ed25519-dalek` is upgraded to 3.0.0 (planned, not done: version 3 renamed its feature flags).
