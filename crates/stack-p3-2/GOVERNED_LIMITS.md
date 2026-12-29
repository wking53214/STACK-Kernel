# Governed limits (kernel side)

`governed_limits.rs` lets the P3.2 kernel read per-agent limits that an external governance
service may tighten (wking53214/experimental, `scripts/adjudication_server.py`). The service
can lower a limit on its own. Only a named human can raise one, the kernel asks for proof of it (last
section), and it treats its own configured default as a hard ceiling either way.

| Piece | What it does |
|---|---|
| `boundary_id(agent, kind)` | `stack.agent.<agent>.<deadline_ns\|tokens_capacity\|memory_capacity_bytes>`; ids outside `[A-Za-z0-9._-]{1,64}` become `h-` + first 24 hex of SHA-256, matching the Python side |
| `UnixSource` (Unix only) | The same request over the service's Unix socket; the timeout covers the whole exchange (on Linux the connect too) |
| `HttpSource` | `GET /boundaries/<id>`, plain HTTP, optional bearer token, timeouts, 64 KB response cap. Refuses to send a token to an address that is not loopback |
| `FileSource` | JSON snapshot `{"<boundary id>": limit, or the whole reply}` for hosts with no network path |
| `GovernedLimits::effective(agent, kind, default)` | cached read (TTL), returns `min(governed, default)` |
| `HardPreemptionKernel::begin_transaction_governed` | starts a transaction with the governed deadline |

Failure behaviour (each tested): service down, slow, 401/404/500, malformed JSON, or a value
that is below 1, negative, a string or null leaves the last good value in force, or the default
if there is none. A fractional value is rounded DOWN (the governance side tightens by a factor, so
0.9 of 512 MiB is 483,183,820.8 bytes); flooring can only make a limit stricter. The comment in `parse_limit` says that, before the fix, the client refused fractions, so the
first trace replays showed every tightened memory cap ignored while whole-numbered token and
deadline limits were applied. Those replays are not in this repo. A governed value above the
default is ignored and counted.
`stats()` exposes `source_errors`, `invalid_values`, `above_ceiling`.

Limits: this crate speaks no TLS (see Transport below). Use a read-only (source) token. On a cache miss the caller waits for the source, up to the source
timeout (next section); the DNS lookup is not covered by it. Only the Rust crate is covered; the C++ headers do not read
governed limits yet. The library enforces only the deadline: `begin_transaction_governed` reads no other limit.
Memory and token limits are readable through `LimitKind`, and the `governed_workload` example
applies them to its own simulated traps, but nothing in the library enforces them yet.

Contract check against the live Python service:
`GOVERNED_E2E_PORT=<port> GOVERNED_E2E_TOKEN=<token> cargo test -p stack-p3-2 -- --ignored e2e_reads`, or over its Unix socket
`GOVERNED_E2E_SOCKET=<path> GOVERNED_E2E_TOKEN=<token> cargo test -p stack-p3-2 -- --ignored e2e_unix`

## Transport

- **Same machine:** `UnixSource` with the service's `ADJUDICATION_UNIX_SOCKET`. Nothing crosses a network and the file's owner and
  mode decide who may connect. Keep it in a directory only the service's user can write to: whoever can create a file at that path
  can pose as the service (they still cannot raise a limit past the configured default).
- **Another machine:** `UnixSource` pointed at a local TLS forwarder that holds the client certificate, in front of the service's TLS
  listener. Run end to end on 2026-12-28 with stunnel and mutual TLS; a forwarder with a certificate from another CA was refused and
  the kernel kept its default. The configuration is in `experimental/docs/DEPLOYMENT_CHECKLIST.md`, item 2. TLS is kept out of this
  crate on purpose: it would bring a TLS stack and certificate handling into the kernel.
- **`HttpSource`** is for loopback. With a token set, a non-loopback address is refused and counted in `source_errors`. This is a behaviour
  change (2026-12-28): a kernel configured that way now runs on its last good value or its default until the transport is fixed.

## A slow service, and a limit that cannot be saved (P3-2 Phase 4)

- **Only the agent being asked about waits.** No lock is held while the service is asked. Runs of the same agent share one question
  and its answer, also when the answer is "no answer", so they do not wait out one timeout after the other.
- **One time limit for the whole exchange**, from connecting to the last byte. Until now it started again with every read, so a
  service sending one byte at a time could hold up every governed run for hours.
- **At most `OPEN_QUESTION_LIMIT` (64) questions are open at once.** One more is not asked and counts as no answer
  (`stats().not_asked`): a known limit stands, marked unconfirmed, and an unknown one holds the run.
- **`governed_deadline` holds an agent whose tighter limit is not safely in the snapshot file** (`LimitNotSaved`), because a restart
  would bring back the longer one or none. Saving is tried again on every run, so the hold ends when the disk works again; the
  service is not needed for that. `stats().not_saved_now` is above 0 as long as it lasts. An approved raise that cannot be saved is
  not held: a restart then gives the shorter limit. Without a snapshot file nothing is held for this, and a restart forgets every limit.
- **A snapshot file that may give a longer limit than the one held is removed.** The hold ends with the process and the file does
  not. After a restart every agent's limit is then unknown, so all of them wait for the service, not only the one that was held.
- `effective` and `effective_for_class` never hold: they apply the tighter value and count the failed save.

Still true:

- If the disk refuses to remove the file as well (a disk that turned read-only), a restart with the service down brings the older,
  longer limit back. Nothing written on that disk could prevent it.
- The service itself answers one request at a time, so an agent can still wait for its own answer behind others.
- A changed limit is written to the snapshot file with the lock held, and a held agent's runs each try it again, so a slow disk
  delays every governed run.
- Only the limit decides whether it is safely saved. A newer version of the same limit that could not be saved is not held for.
- A custom `LimitSource` must bring its own time limit; one that never
returns blocks its own agent and keeps one of the 64 places. `FileSource` has none. Tests: `tests/slow_service.rs`,
`tests/restart.rs`, and with real supervised processes `crates/stack-admission/tests/governed_outage.rs`.

## Class deadlines and the kernel floor (round 23)

`GovernedLimits::effective_for_class(agent, class, default)` returns the lowest of the class limit, the agent limit and the
default. The class limit is a boundary named `stack.agent.<agent>.class.<class>.deadline_ns`; the class part follows the same
safe-id/hash rule as the agent part. The class label must come from the kernel's own tool wrapper, never from the agent. No
class, an empty class, a missing limit or an unusable value gives exactly the whole-agent result. The kernel itself holds a class
deadline to [0.25 x default, default] (`CLASS_DEADLINE_FLOOR`), whatever the service sends; a value raised to the floor is counted
in `stats().below_floor`. At most `CLASS_CACHE_LIMIT` (4096) cache entries are created for class ids; beyond that the default
applies and `class_cache_full` counts it. `begin_transaction_governed_class` is the kernel entry point.

`with_deadline_floor(ratio)` opts in to the same kind of floor for the whole-agent deadline. It is off by default so existing
behavior is unchanged; without it a governed agent deadline of 1 ns is applied as 1 ns. Recommended on.

Defect fixed: `agent_key` did not reserve the `h-` prefix, which the Python side does (an id spelled like a hashed key is hashed
again). An agent named `h-abc` would have read a different boundary from the one the governance side wrote.

Still true of `effective`: without a snapshot file, a kernel restart with the service down applies the default (documented by test).
Tests: `tests/class_deadlines.rs`.

## Validation canary (`governed_workload --canary-share S --canary-ns D0`)

The governance side's validation layer (`TrapPolicy(validate_after=...)` in `experimental`) judges a
tightened deadline by keeping a share of the agent's tasks on the original deadline and comparing the
two groups' trap shares. The workload example implements that: while the governed deadline is below
`D0`, every `round(1/S)`th task by sequence number runs on `D0`, its trap events carry `"canary": true`,
and the summary reports `canary_tasks` and `canary_deadline_traps`, which the replay harness passes to
`TrapBridge.observe_transactions`. The share and `D0` come from the governance side
(`TrapBridge.canary_plan`), one call per agent per slice. A kernel that runs the loop in production
needs the same two things: run the asked-for share on the original deadline, and report both counts.

With `--canary-key K` the canary tasks are chosen by a keyed hash (64-bit FNV-1a over `K|agent|seq`,
membership when the hash is a multiple of `round(1/S)`) rather than by sequence number. Without a key
an agent that knows the rule can complete exactly the canaries and hang the rest, which makes a correct
tightening read as harmful and asks a person to undo it (T16 in the governance threat model; shown in
`experimental/docs/TRACE_TEST_PLAN.md`, round 8). The key must not be readable by the agent, and the
kernel must not reveal to a task which deadline it is running under.

Not checked here: the `experimental` repo (`scripts/adjudication_server.py`, `TrapBridge`,
the T16 threat model and `docs/TRACE_TEST_PLAN.md`) is not part of this checkout. This
document cites those names and does not verify them.

Restart snapshot (opt in): `GovernedLimits::new(...).with_snapshot(path)` keeps the last good governed values in a file, written
(temp file then rename) only when a value changes. After a restart the values are loaded as stale and pass the same checks as live ones
(positive, at most the default, at least the floor), so an edited file can only produce a limit between the floor and the default. The first
lookup asks the service, and a restart is no exception to the raise rule below: a larger answer needs its approval, and "nothing
governed" does not clear a restored value. The version is saved with the value. To forget a limit on purpose, stop the kernel and
remove the file. A corrupt or missing file is ignored and counted (`snapshot_rejected`). Files written before versions were saved are
still read; a kernel older than this one cannot read the new file and starts without it.
Not covered: the file is not encrypted or signed. Someone who can write it can tighten a limit down to the floor, or undo a
tightening up to the default until the service next answers. Keep it where only the kernel's user can write;
a restored value can be stricter than the current governed one while the service is down.

## A limit goes back up only with proof (P3-2 deadline contract v1, 2026-12-28)

Until now the reader followed any higher number up to the default, on the reasoning that the service raises a limit only after a
person approves. The reply never said so, and the kernel could not tell an approval from a fault. Now a higher value is taken only
when the reply's `last_raise` names an approval id, a person, and `approver_verified: true`, its version is newer than the version
this kernel holds, and the new value is no more than what was approved. Otherwise the held value stands and `raise_refused` counts it.
A service that answers "nothing governed" for a limit the kernel holds is treated the same way. A source that sends bare numbers, or
no versions, can lower a limit and never raise it.

This needs `last_raise` in the service's reply (`experimental`, `Governor.boundary_status`). Against an older service a limit can be
tightened as before and cannot be raised.

It separates an approved raise from a mistake. It does not stop somebody who has taken over the service: the approval is the
service's own statement and is not signed.

`GovernedLimits::governed_deadline(agent)` is the strict reader for a kernel that really kills (`stack-admission`, joined by
`stack-governed-deadline`). It never falls back to a default: with no answer ever had for the agent it returns `UnknownLimit`, and the
kernel holds the run. `LimitNotSaved` is the other reason to hold (above). It keeps at most `AGENT_CACHE_LIMIT` (65,536) ids, forgets ungoverned names first, and never forgets a held limit.
