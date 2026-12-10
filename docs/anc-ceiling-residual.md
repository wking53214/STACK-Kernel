# ANC strategy 1: timing residual record

Provenance: this is the README section "Accepted timing residual (ANC strategy 1)" as it stood at commit `4d2287d` (2026-11-19), copied verbatim from `git show 4d2287d:README.md`. It was removed from the README after that commit. Nothing below was re-measured or edited when it was restored here (2026-12-10); its dates and CI observations are as of that commit. The README's "Timing residual (ANC strategy 1)" section is the current summary.

## Accepted timing residual (ANC strategy 1)

Status: documented, not eliminated, and open for direct callers. The padded response still has a small, measurable difference between the two secret-dependent paths. A caller who can time the padded function directly can detect it in minutes (see the November 6, 2026 measurements below), so the per-source guard must be wired in before any deployment. This section is the current record. Where it conflicts with older numbers in `manual/sections/anc_ceiling.md`, this section wins.

### Fast-lane cropped residual (open finding, November 11, 2026)

The test `the_fast_lane_hides_the_cost_of_cheap_operations` (`crates/stack-anc-ceiling/tests/lanes.rs`) pads a cheap operation (50 iterations for class A, 1,500 for class B) through the fast lane (250 µs ceiling, one hard-ceiling bucket) and compares the two classes. Its first-order and second-order checks have not failed. Its cropped check (the line is |t| of 10) failed in 2 of the 5 CI runs seen on November 7 and 11, 2026, at 19.3 and 20.2 at the 50th percentile with a Kolmogorov-Smirnov p-value near 1e-50, and passed in the other 3. The sign of t at the median was negative in both failing runs (-19.3 and -20.2). That is far larger than the spread within a run, so the two samples differed at the median in those runs. Whether that is a property of the fast lane or run-to-run drift on the shared runner (as recorded below for the padded leaky validator, where the sign of the crops changed from run to run) is not established, and two failures do not settle the sign. It did not reproduce on a local 4-vCPU virtual machine (4 of 4 runs passed), so the cause is unknown. The cropped check is therefore recorded as an open finding, moved to `the_fast_lane_cropped_residual_open_finding` (ignored by default, run with `--ignored`), as was done for the padded leaky validator below. The standard lane's cropped check still runs in the blocking test. **Until it is understood, the fast lane is not claimed to hide the cost of cheap operations at the cropped-percentile level.**

### What the residual is

`stack-anc-ceiling` releases every response at admission plus a fixed ceiling (50 µs in the tests). The validator used for measurement is `leaky_validate`, which stops at the first wrong byte. Class A (wrong at byte 0) finishes earlier than class B (wrong at byte 31). After padding, a difference remains between the two classes. Measured values, all on one 4-core virtual machine:

| Setup | Gap, class A minus B | Noise | Result |
|---|---|---|---|
| In-process, padded, 20 runs of 20,000 per class | about -2.8 ns (mean) | run-to-run sd 1.0 ns | 19 of 20 runs negative |
| Loopback socket, 4 connections, one source, 10 runs of 3 s | -2.39 ns | standard error 0.22 ns | t = -10.8, 10 of 10 runs negative |
| Same, A vs A control (no difference expected) | -0.07 ns | standard error 0.33 ns | t = -0.2, valid |
| Loopback socket, 1 connection, 800,000 requests | -3.2 ns (middle 50%) | per request sd 1.28 µs | t = -0.8, not detectable at this sample size |

In the baseline runs (no barrier), the sign was negative in every run we kept, except one subagent session of 10 runs that reported the opposite sign for the same seeds. We have not reproduced that session and don't know its cause. With the barrier added in the server, the sign was mixed (pooled +0.39 ns, not significant).

**Re-measured November 6, 2026 (in-process, large n).** Two runs of 2,000,000 padded calls per class, random class order, one seed each. Full-distribution means are not usable here: the per-request spread is about 21 to 28 µs, so the mean's error is tens of nanoseconds, and the same setup gave a gap of 2.4 ns in one run and 30 ns in the other. The middle-50% estimator used in the table above gave a gap of -0.5 ns and -0.3 ns (class A minus B), with a per-request spread of about 80 ns. So the in-process gap measured here is smaller than the 2.8 ns in the table, and it is not stable across setups: lower-half comparisons with and without the test's calibration step gave values from -1.5 to +1.6 ns and from -0.5 to +3.3 ns, with the sign varying.

Samples needed to reach |t| of 4.5 with this estimator, per class, for a caller that can time the padded function directly: about 33,000 for a 2.8 ns gap, and about 1.0 to 3.5 million for the 0.3 to 0.5 ns gap measured here. At 50 µs per call, the second figure is roughly 2 to 6 minutes of calls. This does not describe a network attacker, whose cost depends on network noise, which we have not measured.

The class-variance gap noted in an earlier review was noise, not evidence of a leak. A no-op operation with no secret-dependent work gave class variance ratios from 0.09 to 38 across seeds. Do not use class variance comparisons as evidence on this machine.

### What an attacker needs (estimates, not measurements on a real network)

These use the standard detection rule (|t| of at least 4.5) and assume independent noise, which is the attacker's best case.

- **One connection, loopback:** about 6.6 million requests per class (about 13 million total). At about 83 µs per round trip, roughly 18 minutes of traffic.
- **Four connections, loopback:** about 70,000 requests per class (about 140,000 total), roughly 2 seconds at about 67,000 requests per second. The per-request noise drops under concurrency, probably because server threads stop sleeping between requests.
- **A network adds noise.** Real networks are noisier than loopback, which raises these numbers. We have not measured a real network, so the attack cost on one is unknown.

**Measured again, November 6, 2026 (loopback, client and server in one process, 2-vCPU machine).** These replace the estimates above where they conflict.

- **One connection:** median round trip about 83 µs, middle-50% noise about 1.1 to 1.4 µs per request. Seven runs (100,000 to 600,000 requests each) gave gap estimates (class A minus B) of -22.6, -19.2, +5.7, -15.3, +11.3, +4.2 and -21.5 ns. Their spread (about 14 ns) is far larger than the sampling error within a run (about 3 ns). Run-to-run drift dominates, so a 2.8 ns residual cannot be read from one run, and the average across runs is about -8 ns with no reliable sign.
- **Four connections:** on this machine the noise rose to about 23 µs per request, because four client threads and four server threads share two vCPUs. Overruns appeared (about 24 per 600,000). The 70,000 figure above was not reproduced here, and it is not comparable, because it came from a 4-vCPU machine whose noise we did not measure.
- **What this means:** on this machine, a network attacker cannot reliably see the residual. The limiting factor is run-to-run drift, not per-request noise. This is one machine, so the 4-vCPU figures are not overturned, only left unverified.

Loopback is the most favorable channel for an attacker. If a real deployment is slower to attack than these figures, that is a property of the network, not of the padding.

### What we tried and why it is not a fix

- **A memory barrier after the validator** (1,000 fences). In-process, it cut the gap to about -0.9 ns, but that result is not a fix. It added about 6 µs per request, and at 4 connections the overrun rate rose from 0.002% to 0.075% and errors from 2 to 34. The release-time check failed, so the barrier was not adopted.
- **Padding overshoot exists even without load.** The 99th percentile release lands 11 to 14 µs past the 50 µs ceiling at every connection count tested (1, 2, 4 and 8). The median overshoot is under 0.1 µs.
- **Overrun replies are a separate timing class.** In the guarded 4-connection run, 2 of about 200,000 padded operations finished after the hard ceiling and were answered with `Trip::Overrun`. Their release time differs from normal replies. The cause is probably the OS briefly descheduling a spinning thread (not measured). Overruns are counted, not hidden.
- **Eight connections:** the stage recorded 2 errors (client or pad, not separated). We have not identified them.

### What limits the damage

- **Per-source guard** (`stack-anc-ceiling::source_guard`, PR #54, merged). Caps requests in flight per source and failed checks per source, with a cooldown. In a 3-second test from one source with 4 connections, 11 requests were admitted and 200,757 were refused, and refused responses were released on the same schedule as admitted ones. The guard is a library module. It is **not yet wired into any service**, and its limits are not tuned, because the legitimate failure rate per source is unknown.
- **A source-spreading attacker** is slowed, not blocked. Each source has its own budget, so cost rises with the number of sources needed.

### What is not claimed

- That the two paths take the same time. They do not: by roughly 0.3 to 3 ns across our runs, with the sign not stable in every setup.
- That the residual is zero, or that the test `calibrated_spin_padding_hides_the_early_exit` proves it. That test checks for a measurable difference under its own rules. It is non-blocking in CI, and it has failed on recent CI runs. Its cropped check now lives in a separate ignored test (`calibrated_spin_padding_cropped_residual_open_finding`); the test named above checks only the first- and second-order statistics. Its cropped checks flag the residual only intermittently: without calibration, 13 of 30 in-process runs had some crop above the line of 10; with calibration, the lower-half check stayed within 3.2 in all 10 runs measured. In CI itself (November 6, 2026), the cropped check on the leaky validator was above 10 in 7 of 9 runs (5 earlier logs, 2 of 3 diagnostic reruns on the same commit). The no-op operation, measured in the same runs with the same calibration, was never above 2.1. The sign of the leaky crops changed from run to run, which fits run-to-run drift rather than a fixed class offset. Locally, with the calibration step, the test passed 60 of 60 runs, so CI's environment is the one that exposes it.
- Attackers on the same physical core, through shared cache, or through a sibling hardware thread (SMT). These are outside the threat model.
- Any real network, any production load pattern, or any second machine.
- That the sign of the residual is fixed across all setups. In the baseline runs it was negative in every run we kept, except one subagent session. With the barrier added, it was mixed.

### How this was accepted

The residual is a documented open risk, not an accepted one. For a direct caller it is practical to detect in minutes. For a network attacker the bound depends on the channel and request budget, which are unmeasured. The mitigation available now is the per-source guard, which is not yet deployed. Anyone deploying the library in front of an untrusted network must (1) wire in the guard, (2) set its limits from the legitimate failure rate for that deployment, (3) monitor overrun and refusal counts, and (4) decide whether the estimates above are acceptable for their threat model.

The loopback measurements came from scratch harnesses that are **not committed to this repository**, so they cannot be reproduced from the repo as it stands.
