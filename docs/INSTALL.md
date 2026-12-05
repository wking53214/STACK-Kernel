# Install and build

Status: draft, written and checked 2026-12-05. Everything under "Verified" was run on the machine described. Nothing here is a supported release: there are no release tags, no prebuilt binaries and no container image.

## What you are installing

The kernel is a set of Rust libraries plus one small C++ program (the worker). There is no server to start. You build a program of your own that links the Rust crates, builds a kernel from `stack_admission::Parts`, and points it at the compiled worker. Two other pieces sit beside it and are installed separately: SIGNET (the separate signer that holds the receipt key) and, if you use human approvals, the issuer.

## Requirements

- Linux on x86-64. The C++ layer compiles with `-mavx2`, and no aarch64 build has been done. The sandbox needs seccomp, POSIX timers and `pidfd`.
- Rust 1.95 or newer (`rust-version` in `Cargo.toml`), on the **stable** channel. Do not build with nightly on a CPU with AVX-512: the signature library in use has a known bug in that combination (RUSTSEC-2026-0620, see `.cargo/audit.toml`).
- A C++23 compiler (tested with g++ 13.3; older versions are untested), CMake 3.22 or newer, and Catch2 3 for the C++ tests.
- Network access to github.com when building `stack-signet-signer`: it depends on SIGNET's Rust client at one exact commit.
- Postgres and Redis are **not** needed for the kernel. They belong to sentinel_os.

## Verified

2026-12-05: Ubuntu 24.04 on x86-64, g++ 13.3.0, CMake 3.28.3, Catch2 3.4.0, Rust and cargo 1.97.0.

On Ubuntu 24.04 the package index may need refreshing before Catch2 can be found:

```
apt-get update && apt-get install -y catch2
```

Rust:

```
cargo build --workspace --locked
cargo test -p stack-admission -p stack-receipt -p stack-signet-signer --locked
```

The workspace builds, and those test suites pass.

C++ (from the repository root):

```
cmake -S cpp -B build/cpp
cmake --build build/cpp -j"$(nproc)"
ctest --test-dir build/cpp --output-on-failure -LE needs-root
```

All 25 tests pass. One more test needs root and is left out by `-LE needs-root`, as in CI.

Without Catch2, the CMake configure step stops with "Configuring incomplete".

## The worker program

The kernel runs work in a separate program, `stack_worker`, built by the C++ step. A kernel will not start without it. `WorkerConfig` takes:

- the absolute path of the worker program;
- its SHA-256 (required: a missing hash makes the executor fail closed, and every run executes only an image that hashes to it);
- the capability bits every run requires, granted with `stack_ffi::host_set_capabilities`;
- the tokens each run costs and a reap timeout.

The tests use `stack_ffi::WORKER_BUILD_PATH`, the path of the worker from the same build. A deployment names its own absolute path and pins its hash.

## Signing receipts through SIGNET

Install SIGNET separately (see its README, "Running it"). Register a purpose whose label is `stack-receipt/signature/1\n` (exported as `stack_signet_signer::RECEIPT_LABEL`), and give the kernel the public key of that purpose's current key. See the CHANGELOG entry "Receipts signed outside the kernel".

## Known limits

- The sandboxed worker shares the caller's user id, filesystem view and network namespace. Seccomp, not a container, is what stops it opening files or sockets (`cpp/CONTAINMENT.md`).
- The production worker set is fixed. Real worker programs and argument delivery are planned, not built.
- Some timing tests can fail on a loaded machine. Rerun a failing test alone before treating it as a regression.
- No upgrade path, no versioned releases, and no support terms exist yet.
