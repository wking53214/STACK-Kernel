# Core crate usage audit

Audited commit: `0ba9a6f` (main after PR #104). Date: 2026-12-01. Auditor: Claude, for William N. King.

Question: is the public part of the five core crates (`stack-inlet`, `stack-minotaur`, `stack-bumpers`, `stack-greenwave`, `stack-transmission`) used by anything other than their own tests and the ANC test harness?

Labels: EXECUTED (a program ran and produced the result), INSPECTED (read in the code), UNKNOWN (not checked).

## Answer

- No shipping crate depends on any of the five (INSPECTED in every `Cargo.toml`). The only crate outside them that names them is `stack-anc-harness`, and only under `[dev-dependencies]`, so they are never built into anything except a test.
- Inside `stack-anc-harness` they are used by one test file, `tests/cns_outcome.rs`, which checks that every copy of the CNS `GateOutcome` vocabulary spells `pass`, `retry` and `terminal_breach` the same way (INSPECTED).
- Of 764 public items in the five crates, 25 are used outside their own crate, all by that one test: in each crate the `GateOutcome` enum, its three variants and its `as_str` method. No behaviour of these crates (filtering, detection, scheduling, queueing) is used outside their own crate (EXECUTED, method below).

So the five crates are standalone reference designs. Their own tests are their only real users.

## Method (EXECUTED)

1. A SCIP index of the whole workspace was built with rust-analyzer (standalone 0.3.3138) against the Rust 1.97 standard library source. The index records every definition and every reference, resolved by the compiler front end rather than by text search.
2. Public items were collected from each crate's `src/`: items declared `pub` that are reachable from outside the crate (through `pub mod` or a `pub use` re-export), the `pub` methods and fields of public types, and the variants of public enums. Items inside `#[cfg(test)]` code were left out.
3. Each reference to a public item was sorted by where it is. Lines that only import, re-export, open an `impl` block or sit in a comment were not counted, nor were references inside the item's own definition.
4. Each item went into the first group that applies: used outside its own crate, used by its own crate's non-test code, used only by its own tests (`tests/` or `#[cfg(test)]` code), used by nothing.

Checks on the method:

- Positive control: it found the one known outside user (`stack-anc-harness/tests/cns_outcome.rs`) and all 25 of the items that file uses.
- Correction before publication: a fresh-context reviewer found that the first run reported `as_str` as used outside in only two crates. The cause was the grouping script, not the index: it skipped the methods of non-generic types declared in private modules (the index did record the references). The pattern was fixed and the whole trace rerun; every number here is from the rerun. The counts for `stack-greenwave` and `stack-transmission` did not change; those for the other three crates went up.
- Thirteen verdicts were checked by hand against the source and all thirteen matched: the span constants in `stack-inlet` and `stack-greenwave`, `GreenWave::stage_count`, `PhaseTable::lane_count`, `Inlet::stream_config`, `GATE_NAME`, `Transmission::shift` and `engage` (called only in the test module that starts at line 873 of `transmission.rs`), `rollback_on_trip`, `Normalized::into_parts`, `StringSpec::with_char_policy`, `NumericSpec::canonical_unit`, `Thread::recent_capacity` (the code calls a private function of the same name instead), and `Verdict::is_empty` in `stack-inlet`.

## Results

| Crate | Public items | Used outside | Own code | Own tests only | Nothing |
|---|---|---|---|---|---|
| `stack-inlet` | 105 | 5 | 76 | 13 | 11 |
| `stack-minotaur` | 125 | 5 | 96 | 22 | 2 |
| `stack-bumpers` | 165 | 5 | 128 | 26 | 6 |
| `stack-greenwave` | 263 | 5 | 209 | 34 | 15 |
| `stack-transmission` | 106 | 5 | 82 | 18 | 1 |
| **Total** | **764** | **25** | **591** | **113** | **35** |

### Used by nothing (35)

- `stack-greenwave` (15): `cop::RequestId::lane`, `cop::TrafficCop::clock`, `outcome::GatePosition::as_str`, `table::PhaseTable::is_empty`, `table::PhaseTable::lane_count`, `wave::GreenWave::stage_count`, the module `telemetry::spans` and its 8 constants `ADMIT`, `BUILD`, `COMPLETE`, `DRIVE`, `POLL`, `RELEASE_WAIT`, `RESET`, `STAGE_CHECK`.
- `stack-inlet` (11): `Inlet::config`, `Inlet::stream_config`, `telemetry::describe_metrics`, `verdict::GATE_NAME`, `verdict::GatePosition::as_str`, `verdict::ReasonSet::len`, `verdict::Verdict::is_empty`, the module `telemetry::spans` and its 3 constants `PRECHECK`, `STREAM`, `WINNOW`.
- `stack-bumpers` (6): `bumper::Bumper::config`, `bumper::Bumper::spec`, `bumper::Normalized::into_parts`, `spec::EnumSpec::variants`, `spec::NumericSpec::canonical_unit`, `spec::StringSpec::with_char_policy`.
- `stack-minotaur` (2): `thread::Thread::recent_capacity`, `trip::GATE_NAME`.
- `stack-transmission` (1): `transmission::DriveGuard::gear`.

Finding (LOW, INSPECTED): the 11 span-name constants in `stack-inlet` and `stack-greenwave` are not used by the code that opens those spans. The code writes the same text as a literal (for example `"stack.inlet.winnow"` in `stack-inlet/src/lib.rs`), so a constant and its span can drift apart unnoticed. `stack-minotaur` uses its constants.

### Used only by their own tests (113)

These include each crate's main entry points, which is what a design that nothing else calls looks like.

- `stack-bumpers` (26): `bumper::Bumper` with `POSITION`, `new`, `normalize`; `bumper::Normalized::corrections`, `get`, `outcome`, `to_input`, `values`; `error::Rejection::has`; `error::TripReason::ALL`; `outcome::GatePosition::as_str`; `outcome::Resolution::as_str`; `spec::EnumSpec::new`; `spec::NumericSpec::new`, `with_units`; `spec::ParamSpec::optional`, `required`; `spec::StringSpec::new`, `with_min_len`; `spec::VariantSpec::new`, `alias`; `telemetry::describe_metrics`; `value::CorrectionKind::LABELS`; `value::NormalizedValue::as_f64`, `as_str`.
- `stack-greenwave` (34): `LaneId::new`; `clock::ManualClock` with `new`, `advance`, `set`; `cop::DispatchTicket::arrived_at`, `dispatch_phase`, `dispatched_at`, `lane`; `cop::TrafficCop::green_wave`, `lane_cap`, `owner_at`, `poll`, `reset`, `stage_check`, `total_queued`, `wave_schedule`; `driver::GreenWaveDriver` with `new`, `with_cop`, `admit`, `clock`, `release`, `run`; `error::ConfigError::outcome`, `resolution`; `error::Trip::position`, `retry_after`; `table::PhaseTable::len`, `phases_of`; `telemetry::describe_metrics`; `timing::Timing::epoch_len`, `is_epoch_boundary`, `phases_per_epoch`.
- `stack-inlet` (13): `BYTE_CLASS_COUNT`; `Inlet` with `new`, `precheck`, `scanner`, `winnow`, `with_log_key`; `Scanner::feed`, `finish`; `telemetry::LogKey::new`; `verdict::ReasonSet::is_empty`; `verdict::Verdict::position`, `sha256_hex`.
- `stack-minotaur` (22): `fingerprint::Fingerprint::from_digest`, `of_bytes`; `rollback_on_trip`; `telemetry::describe_metrics`; `thread::Thread::new`, `breadcrumbs`, `config`, `depth`, `is_degraded`, `is_halted`, `lifetime_steps`, `operator_reset`, `rewind`, `steps`, `tracked_capacity`, `tracked_states`, `trips`, `untracked_transitions`; `thread::Walk` with `descend`, `record`, `thread`.
- `stack-transmission` (18): `telemetry::ALL_METRICS`, `PROMETHEUS_RULES`; `transmission::Transmission` with `new`, `config`, `current_epoch`, `engage`, `operator_halt`, `operator_reset`, `shift`, `shift_from`, `status`; `transmission::DriveGuard::config`; `transmission::ShiftRefused::into_config`, `trip`; `vocab::Reason::ALL`; `vocab::Trip::outcome`, `resolution`.

## Limits

- Members that implement a trait (`impl Trait for Type`) were not counted. Calls through a trait are hard to attribute to one type, and those members are public only because the trait is.
- "Own code" counts any reference from non-test code, including code that is itself reached only from tests. Because nothing outside these crates uses their behaviour, every item in that group is in practice reached only through tests.
- Macros: a reference made only inside a macro the indexer cannot expand would be missed. The hand checks found no such case.
- Other repositories: whether any repository outside STACK-Kernel calls these crates is UNKNOWN. This audit read only this repository.
- To rerun: build a SCIP index of the workspace with `rust-analyzer scip` (with `RUST_SRC_PATH` pointing at the standard library source) and apply the grouping rules above. The script used is not committed.
