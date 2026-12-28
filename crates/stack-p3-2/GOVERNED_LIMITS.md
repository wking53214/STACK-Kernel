# Governed limits (kernel side)

`governed_limits.rs` lets the P3.2 kernel read per-agent limits that an external governance
service may tighten (wking53214/experimental, `scripts/adjudication_server.py`). The service
can lower a limit on its own. Only a named human can raise one, and the kernel treats its own
configured default as a hard ceiling either way.

| Piece | What it does |
|---|---|
| `boundary_id(agent, kind)` | `stack.agent.<agent>.<deadline_ns\|tokens_capacity\|memory_capacity_bytes>`; ids outside `[A-Za-z0-9._-]{1,64}` become `h-` + first 24 hex of SHA-256, matching the Python side |
| `UnixSource` (Unix only) | The same request over the service's Unix socket; connect, read and write are all bounded by the timeout on Linux |
| `HttpSource` | `GET /boundaries/<id>`, plain HTTP, optional bearer token, timeouts, 64 KB response cap. Refuses to send a token to an address that is not loopback |
| `FileSource` | JSON snapshot `{"<boundary id>": limit}` for hosts with no network path |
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

Limits: this crate speaks no TLS (see Transport below). Use a read-only (source) token. On a cache miss, `effective` waits for the source. Each socket step (connect, write, read)
is capped by the source timeout, but the total can run longer if the server sends bytes slowly,
and the DNS lookup is not covered by the timeout. Call `effective` from a refresher thread if
that matters. Only the Rust crate is covered; the C++ headers do not read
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

Still true: the cache is in memory only, so a kernel restart with the service down applies the default (documented by test).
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
lookup asks the service: a larger answer (a person loosened it) replaces the restored value, "nothing governed" clears it, and only an
unreachable service leaves the restored value in force. A corrupt or missing file is ignored and counted (`snapshot_rejected`).
Not covered: the file is not encrypted or signed (an attacker who can write it can only tighten, down to the floor, which is a denial of service
bounded by that floor); a restored value can be stricter than the current governed one while the service is down.
