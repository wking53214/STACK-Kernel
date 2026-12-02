# Core crate usage audit

Audited commit: `0ba9a6f` (main after PR #104). Date: 2026-12-01. Auditor: Claude, for William N. King.

Question: is the public part of the five core crates (`stack-inlet`, `stack-minotaur`, `stack-bumpers`, `stack-greenwave`, `stack-transmission`) used by anything other than their own tests and the ANC test harness?

Labels: EXECUTED (a program ran and produced the result), INSPECTED (read in the code), UNKNOWN (not checked).

## Answer

- No shipping crate depends on any of the five (INSPECTED in every `Cargo.toml`). The only crate outside them that names them is `stack-anc-harness`, and only under `[dev-dependencies]`, so they are never built into anything except a test.
- Inside `stack-anc-harness` they are used by one test file, `tests/cns_outcome.rs`, which checks that every copy of the CNS `GateOutcome` vocabulary spells `pass`, `retry` and `terminal_breach` the same way (INSPECTED).
- Of 659 public items in the five crates, 22 are used outside their own crate, all by that one test: each crate's `GateOutcome` enum, its three variants, and in two crates its `as_str` method. No behaviour of these crates (filtering, detection, scheduling, queueing) is used outside their own crate (EXECUTED, method below).

So the five crates are standalone reference designs. Their own tests are their only real users.

## Method (EXECUTED)

1. A SCIP index of the whole workspace was built with rust-analyzer (standalone 0.3.3138) against the Rust 1.97 standard library source. The index records every definition and every reference, resolved by the compiler front end rather than by text search.
2. Public items were collected from each crate's `src/`: items declared `pub` that are reachable from outside the crate (through `pub mod` or a `pub use` re-export), the `pub` methods and fields of public types, and the variants of public enums. Items inside `#[cfg(test)]` code were left out.
3. Each reference to a public item was sorted by where it is. Lines that only import, re-export, open an `impl` block or sit in a comment were not counted, nor were references inside the item's own definition.
4. Each item went into the first group that applies: used outside its own crate, used by its own crate's non-test code, used only by its own tests (`tests/` or `#[cfg(test)]` code), used by nothing.

Checks on the method:

- Positive control: it found the one known outside user (`stack-anc-harness/tests/cns_outcome.rs`).
- Eight verdicts were checked by hand against the source and all eight matched: the span constants in `stack-inlet` and `stack-greenwave`, `GreenWave::stage_count`, `PhaseTable::lane_count`, `Inlet::stream_config`, `GATE_NAME`, `Transmission::shift` and `engage` (called only in the test module that starts at line 873 of `transmission.rs`), and `rollback_on_trip`.

## Results

| Crate | Public items | Used outside | Own code | Own tests only | Nothing |
|---|---|---|---|---|---|
| `stack-inlet` | 78 | 4 | 56 | 10 | 8 |
| `stack-minotaur` | 96 | 4 | 85 | 6 | 1 |
| `stack-bumpers` | 116 | 4 | 110 | 2 | 0 |
| `stack-greenwave` | 263 | 5 | 209 | 34 | 15 |
| `stack-transmission` | 106 | 5 | 82 | 18 | 1 |
| **Total** | **659** | **22** | **542** | **70** | **25** |

### Used by nothing (25)

- `stack-greenwave` (15): `cop::RequestId::lane`, `cop::TrafficCop::clock`, `outcome::GatePosition::as_str`, `table::PhaseTable::is_empty`, `table::PhaseTable::lane_count`, `wave::GreenWave::stage_count`, the module `telemetry::spans` and its 8 constants `ADMIT`, `BUILD`, `COMPLETE`, `DRIVE`, `POLL`, `RELEASE_WAIT`, `RESET`, `STAGE_CHECK`.
- `stack-inlet` (8): `Inlet::config`, `Inlet::stream_config`, `telemetry::describe_metrics`, `verdict::GATE_NAME`, the module `telemetry::spans` and its 3 constants `PRECHECK`, `STREAM`, `WINNOW`.
- `stack-minotaur` (1): `trip::GATE_NAME`.
- `stack-transmission` (1): `transmission::DriveGuard::gear`.

Finding (LOW, INSPECTED): the 11 span-name constants in `stack-inlet` and `stack-greenwave` are not used by the code that opens those spans. The code writes the same text as a literal (for example `"stack.inlet.winnow"` in `stack-inlet/src/lib.rs`), so a constant and its span can drift apart unnoticed. `stack-minotaur` uses its constants.

### Used only by their own tests (70)

These include each crate's main entry points, which is what a design that nothing else calls looks like.

- `stack-bumpers` (2): `bumper::Bumper`, `telemetry::describe_metrics`.
- `stack-greenwave` (34): `LaneId::new`; `clock::ManualClock` with `new`, `advance`, `set`; `cop::DispatchTicket::arrived_at`, `dispatch_phase`, `dispatched_at`, `lane`; `cop::TrafficCop::green_wave`, `lane_cap`, `owner_at`, `poll`, `reset`, `stage_check`, `total_queued`, `wave_schedule`; `driver::GreenWaveDriver` with `new`, `with_cop`, `admit`, `clock`, `release`, `run`; `error::ConfigError::outcome`, `resolution`; `error::Trip::position`, `retry_after`; `table::PhaseTable::len`, `phases_of`; `telemetry::describe_metrics`; `timing::Timing::epoch_len`, `is_epoch_boundary`, `phases_per_epoch`.
- `stack-inlet` (10): `BYTE_CLASS_COUNT`; `Inlet` with `new`, `precheck`, `scanner`, `winnow`, `with_log_key`; `Scanner::feed`, `finish`; `telemetry::LogKey::new`.
- `stack-minotaur` (6): `rollback_on_trip`, `telemetry::describe_metrics`, `thread::Walk` with `descend`, `record`, `thread`.
- `stack-transmission` (18): `telemetry::ALL_METRICS`, `PROMETHEUS_RULES`; `transmission::Transmission` with `new`, `config`, `current_epoch`, `engage`, `operator_halt`, `operator_reset`, `shift`, `shift_from`, `status`; `transmission::DriveGuard::config`; `transmission::ShiftRefused::into_config`, `trip`; `vocab::Reason::ALL`; `vocab::Trip::outcome`, `resolution`.

## Limits

- Members that implement a trait (`impl Trait for Type`) were not counted. Calls through a trait are hard to attribute to one type, and those members are public only because the trait is.
- "Own code" counts any reference from non-test code, including code that is itself reached only from tests. Because nothing outside these crates uses their behaviour, every item in that group is in practice reached only through tests.
- Macros: a reference made only inside a macro the indexer cannot expand would be missed. The eight hand checks found no such case.
- Other repositories: whether any repository outside STACK-Kernel calls these crates is UNKNOWN. This audit read only this repository.
- To rerun: build a SCIP index of the workspace with `rust-analyzer scip` (with `RUST_SRC_PATH` pointing at the standard library source) and apply the grouping rules above. The script used is not committed.
