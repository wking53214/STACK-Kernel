//! P3-2 deadline contract v1, Phase 2: the governed deadline reaches the REAL
//! supervised worker. A real child process that never ends is killed at the
//! governed deadline, and nothing here can make a run longer than approved.
//!
//! The reader is the real one (`stack-p3-2`), fed from a file that stands in for
//! the governance service. Every key is a TEST FIXTURE (tests/common/mod.rs).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::*;
use serde_json::{json, Value};
use stack_admission::{
    binding, execution_binding, Admission, AdmissionResult, BuildError, ExecutionLimits,
    KernelPolicy, RefusalReason, Refused, Stage, WorkerKind,
};
use stack_governed_deadline::GovernedDeadlineSource;
use stack_p3_2::governed_limits::{FileSource, GovernedLimits, HttpSource};
use stack_receipt::{
    Attempted, Check, Event, ExitObserved, Expectations, GovernedDeadline, Outcome, Verdict,
};
use stack_trident::canonical::to_canonical_bytes;
use stack_trident::TridentConfig;

const MS: u64 = 1_000_000;
/// What the capability is issued for. Long, so that a kill near it cannot be
/// mistaken for a kill at the governed deadline.
const APPROVED: u64 = 3_000 * MS;
const FLOOR: u64 = 100 * MS;
/// Kill, reap and scheduling on a loaded machine.
const SLACK: u64 = 1_000 * MS;

/// `all_pass` about a subject that names `agent`, with the digests and the root
/// recomputed as CNS would.
fn case_for(agent: Option<Value>) -> Value {
    let mut case = all_pass();
    if let Some(a) = agent {
        case["subject"]["agent_id"] = a;
    }
    let limits = TridentConfig::default().limits();
    let digest = binding::subject_digest(&case["subject"], &limits).unwrap();
    for v in case["verdicts"].as_array_mut().unwrap() {
        v["digest"] = json!(digest.to_hex());
    }
    let seats: Vec<String> = serde_json::from_value(case["seats"].clone()).unwrap();
    let text = |v: &Value, k: &str| v[k].as_str().unwrap().to_owned();
    let verdicts: Vec<Verdict> = case["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| Verdict {
            gate: text(v, "gate"),
            position: match text(v, "position").as_str() {
                "alpha" => stack_receipt::GatePosition::Alpha,
                _ => stack_receipt::GatePosition::Omega,
            },
            outcome: stack_receipt::GateOutcome::parse(&text(v, "outcome")).unwrap(),
            subject: text(v, "subject"),
            digest: text(v, "digest"),
        })
        .collect();
    case["subject_digest"] = json!(digest.to_hex());
    case["root"] = json!(stack_receipt::decision_root(&seats, &verdicts).to_hex());
    case
}

fn named() -> Value {
    case_for(Some(json!("agent-7")))
}

/// The file standing in for the service, and the reader's own saved limits.
struct Service {
    answers: PathBuf,
    saved: PathBuf,
}

impl Service {
    fn new(dir: &Path) -> Self {
        Self {
            answers: dir.join("service.json"),
            saved: dir.join("saved-limits.json"),
        }
    }
    fn says(&self, reply: Value) {
        std::fs::write(
            &self.answers,
            json!({"stack.agent.agent-7.deadline_ns": reply}).to_string(),
        )
        .unwrap();
    }
    fn governs_nothing(&self) {
        std::fs::write(&self.answers, "{}").unwrap();
    }
    fn goes_down(&self) {
        std::fs::remove_file(&self.answers).unwrap();
    }
    /// A kernel's reader, new or restarted: it asks on every run.
    fn reader(&self) -> Box<GovernedDeadlineSource<FileSource>> {
        let source = FileSource {
            path: self.answers.clone(),
        };
        Box::new(GovernedDeadlineSource(
            GovernedLimits::new(source, Duration::ZERO).with_snapshot(&self.saved),
        ))
    }
}

fn limit(ns: u64, version: u64) -> Value {
    json!({"limit": ns, "version": version, "last_raise": null})
}
fn raised(ns: u64, version: u64) -> Value {
    json!({"limit": ns, "version": version, "last_raise": {"version": version, "limit": ns,
           "approval_id": "g-1", "approved_by": "alice", "approver_verified": true}})
}

fn approved_policy() -> KernelPolicy {
    let mut p = policy();
    p.limits = ExecutionLimits::with_deadline_ns(APPROVED);
    p
}

/// A kernel over `dir` with governed deadlines on.
fn governed(dir: &Path, p: KernelPolicy, service: &Service) -> Harness {
    let mut h = Builder::new(dir).policy(p).start();
    h.admission = h
        .admission
        .with_governed_deadlines(service.reader(), FLOOR)
        .unwrap();
    h
}

fn attempts(h: &Harness) -> Vec<Attempted> {
    stack_receipt::parse_log(&h.receipt_bytes())
        .unwrap()
        .records
        .iter()
        .filter_map(|r| match &r.record().event {
            Event::Attempted(a) => Some(a.clone()),
            _ => None,
        })
        .collect()
}

/// Runs the worker that never ends and returns how long it lived. It must have
/// been killed by the supervisor for its deadline, and the auditor who knows
/// only the APPROVED limits must accept the record.
fn killed_after(h: &Harness, case: &Value) -> u64 {
    let r = h.process(honest_payload(case, "spin"));
    let AdmissionResult::Unsuccessful(u) = r else {
        panic!("{r:?}")
    };
    assert_eq!(u.outcome, Outcome::TimedOut);
    let log = stack_receipt::parse_log(&h.receipt_bytes()).unwrap();
    let Event::TerminalObserved(t) = &log.records.last().unwrap().record().event else {
        panic!("the supervisor's own observation is recorded")
    };
    assert_eq!(
        t.observed.exit,
        ExitObserved::KilledBySupervisor { signal: 9 }
    );
    let l = h.policy.limits;
    let approved = stack_receipt::AppliedLimits {
        wall_clock_deadline_ns: l.wall_clock_deadline_ns,
        ..expected_worker_limits()
    };
    let v = h.verify_log(Expectations {
        worker_limits: Some(&approved),
        ..Expectations::default()
    });
    assert!(v.findings.is_empty(), "{}", v.to_json());
    for e in &v.executions {
        assert!(e.findings.is_empty(), "{}", e.to_json());
    }
    u.elapsed_ns
}

fn held(h: &Harness, case: &Value) -> Refused {
    let before = h.runs();
    let r = h.refusal(honest_payload(case, "spin"));
    assert_eq!(h.runs(), before, "nothing started");
    assert_eq!(r.stage, Stage::Authorization);
    h.assert_rejected_recorded(&r);
    r
}

#[test]
fn a_real_process_that_never_ends_is_killed_at_the_governed_deadline() {
    // Both ways a kernel can hold its worker: the seam in `Parts`, and the one a
    // shipped build uses (`with_supervised_executor`), which can also be cancelled.
    for shipped in [false, true] {
        real_kill(shipped);
    }
}

fn real_kill(shipped: bool) {
    let dir = TempDir::new("gov-kill");
    let s = Service::new(dir.path());
    s.says(limit(400 * MS, 2));
    let mut h = governed(dir.path(), approved_policy(), &s);
    if shipped {
        h.admission = h.admission.with_supervised_executor(test_executor());
    }
    let lived = killed_after(&h, &named());
    println!(
        "observed (shipped path: {shipped}): approved 3000 ms, governed 400 ms, killed after {} ms",
        lived / MS
    );
    assert!((400 * MS..400 * MS + SLACK).contains(&lived), "{lived}");

    let a = &attempts(&h)[0];
    assert_eq!(a.worker.unwrap().limits.wall_clock_deadline_ns, 400 * MS);
    assert_eq!(
        a.governed,
        Some(GovernedDeadline {
            agent_id: "agent-7".into(),
            approved_ns: APPROVED,
            floor_ns: FLOOR,
            governed_ns: Some(400 * MS),
            governed_version: 2,
            confirmed: true,
        })
    );
}

#[test]
fn the_control_with_nothing_governed_the_same_process_lives_to_the_approved_deadline() {
    let dir = TempDir::new("gov-control");
    let s = Service::new(dir.path());
    s.governs_nothing();
    let h = governed(dir.path(), approved_policy(), &s);
    let lived = killed_after(&h, &named());
    println!(
        "observed: approved 3000 ms, nothing governed, killed after {} ms",
        lived / MS
    );
    assert!((APPROVED..APPROVED + SLACK).contains(&lived), "{lived}");
}

#[test]
fn nothing_the_service_says_runs_longer_than_approved_or_shorter_than_the_floor() {
    let mut p = policy();
    p.limits = ExecutionLimits::with_deadline_ns(400 * MS);
    for (says, given) in [
        (limit(60_000 * MS, 2), 400 * MS),
        (raised(60_000 * MS, 9), 400 * MS),
        (json!(u64::MAX), 400 * MS),
        (limit(1, 2), FLOOR),
    ] {
        let dir = TempDir::new("gov-bounds");
        let s = Service::new(dir.path());
        s.says(says.clone());
        let h = governed(dir.path(), p.clone(), &s);
        let lived = killed_after(&h, &named());
        assert!((given..given + SLACK).contains(&lived), "{says}: {lived}");
        assert_eq!(
            attempts(&h)[0]
                .worker
                .unwrap()
                .limits
                .wall_clock_deadline_ns,
            given
        );
    }
}

#[test]
fn after_a_tightening_only_an_approved_raise_lengthens_a_run_and_a_restart_does_not() {
    let dir = TempDir::new("gov-raise");
    let s = Service::new(dir.path());
    s.says(limit(200 * MS, 2));
    let h = governed(dir.path(), approved_policy(), &s);
    let given = |h: &Harness| {
        killed_after(h, &named());
        let a = attempts(h).pop().unwrap();
        (
            a.worker.unwrap().limits.wall_clock_deadline_ns / MS,
            a.governed.unwrap().confirmed,
        )
    };
    assert_eq!(given(&h), (200, true));
    s.says(limit(900 * MS, 3)); // higher, nobody approved it
    assert_eq!(given(&h), (200, false));
    s.governs_nothing(); // the service forgot
    assert_eq!(given(&h), (200, false));
    s.goes_down();
    assert_eq!(given(&h), (200, false));

    // A restart with the service down: the saved limit stands.
    let (admission, now, next) = (
        h.admission,
        stack_authority::Clock::now_unix_ms(h.clock.as_ref()),
        50,
    );
    drop(admission);
    let mut h = Builder::restarting(dir.path(), now)
        .policy(approved_policy())
        .start_after_release();
    h.set_next_seq(next);
    h.admission = h
        .admission
        .with_governed_deadlines(s.reader(), FLOOR)
        .unwrap();
    assert_eq!(given(&h), (200, false));
    s.says(limit(900 * MS, 3)); // still nobody
    assert_eq!(given(&h), (200, false));
    s.says(raised(500 * MS, 4)); // a named, checked person
    assert_eq!(given(&h), (500, true));
}

#[test]
fn an_unknown_limit_holds_the_run_without_using_its_capability() {
    let dir = TempDir::new("gov-hold");
    let s = Service::new(dir.path()); // down, and nothing saved
    let h = governed(dir.path(), approved_policy(), &s);
    let case = named();
    let payload = honest_payload(&case, "echo"); // a one-time capability
    let r = h.refusal(payload.clone());
    assert_eq!(r.reason, RefusalReason::DeadlineUnknown("agent-7".into()));
    h.assert_rejected_recorded(&r);
    assert_eq!(h.runs(), 0);
    s.governs_nothing(); // the service is back and says so
    assert!(
        h.process(payload).is_success(),
        "the same capability still works"
    );
}

#[test]
fn a_request_that_does_not_name_its_agent_is_refused() {
    let dir = TempDir::new("gov-name");
    let s = Service::new(dir.path());
    s.says(limit(400 * MS, 2));
    let h = governed(dir.path(), approved_policy(), &s);
    for bad in [
        None,
        Some(json!("")),
        Some(json!(7)),
        Some(json!("x".repeat(129))),
    ] {
        assert_eq!(
            held(&h, &case_for(bad)).reason,
            RefusalReason::AgentNotNamed
        );
    }
    // The name is sealed: another one under the same approval is another subject.
    let mut swapped = honest_payload(&named(), "spin");
    swapped["subject"]["agent_id"] = json!("agent-8");
    let r = h.refusal(swapped);
    assert_eq!(r.stage, Stage::Binding, "{:?}", r.reason);
}

#[test]
fn the_capability_is_still_checked_against_the_approved_limits_exactly() {
    let dir = TempDir::new("gov-cap");
    let s = Service::new(dir.path());
    s.says(limit(400 * MS, 2));
    let mut p = approved_policy();
    p.require_execution_binding = true;
    let h = governed(dir.path(), p.clone(), &s);
    let case = named();
    let bound_to = |limits: ExecutionLimits| {
        let args =
            to_canonical_bytes(&args(), &TridentConfig::production(KERNEL).limits()).unwrap();
        let mut spec = CapSpec::for_case(&case, "echo", RESOURCE);
        spec.binding = Some(execution_binding(&args, WorkerKind::ReturnBytes, &limits));
        payload_with(&case, &spec.issue(), "echo", RESOURCE)
    };
    assert!(h.process(bound_to(p.limits)).is_success());
    assert_eq!(
        attempts(&h)[0]
            .worker
            .unwrap()
            .limits
            .wall_clock_deadline_ns,
        400 * MS
    );
    let mut memory = p.limits;
    memory.address_space_bytes += 1;
    for other in [
        ExecutionLimits::with_deadline_ns(APPROVED + 1),
        ExecutionLimits::with_deadline_ns(400 * MS), // the governed value is not what was approved
        memory,
    ] {
        let r = h.refusal(bound_to(other));
        assert_eq!(
            r.reason,
            RefusalReason::Authorization(stack_authority::AuthzError::LimitsMismatch)
        );
    }
    assert_eq!(h.runs(), 1);
}

#[test]
fn a_change_during_a_run_does_not_touch_that_run() {
    let dir = TempDir::new("gov-midrun");
    let s = Service::new(dir.path());
    s.says(limit(800 * MS, 2));
    let h = governed(dir.path(), approved_policy(), &s);
    let lived = std::thread::scope(|t| {
        let run = t.spawn(|| killed_after(&h, &named()));
        while h.admission.in_flight() == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        s.says(limit(150 * MS, 3));
        run.join().unwrap()
    });
    assert!((800 * MS..800 * MS + SLACK).contains(&lived), "{lived}");
    let lived = killed_after(&h, &named());
    assert!(
        (150 * MS..150 * MS + SLACK).contains(&lived),
        "the next run: {lived}"
    );
}

#[test]
fn work_that_finishes_or_fails_by_itself_is_not_a_deadline_kill() {
    let dir = TempDir::new("gov-normal");
    let s = Service::new(dir.path());
    s.says(limit(1_000 * MS, 2));
    let h = governed(dir.path(), approved_policy(), &s);
    assert!(h.process(honest_payload(&named(), "echo")).is_success());
    for op in ["crash", "exit", "forbidden"] {
        let AdmissionResult::Unsuccessful(u) = h.process(honest_payload(&named(), op)) else {
            panic!("{op}")
        };
        assert_ne!(u.outcome, Outcome::TimedOut, "{op}");
    }
}

#[test]
fn turned_off_everything_is_as_before_and_the_floor_must_make_sense() {
    let dir = TempDir::new("gov-off");
    let h = Builder::new(dir.path()).start();
    for case in [named(), all_pass()] {
        assert!(h.process(honest_payload(&case, "echo")).is_success());
    }
    for a in attempts(&h) {
        assert_eq!(a.governed, None);
        assert_eq!(a.worker.unwrap().limits, expected_worker_limits());
    }
    let v = h.verify_log(Expectations::default());
    assert!(!v.executions[0]
        .scope
        .checked
        .contains(&Check::GovernedDeadlineConsistent));

    let turn_on = |floor| {
        let d = TempDir::new("gov-floor");
        let a: Admission = Builder::new(d.path()).start().admission;
        a.with_governed_deadlines(Service::new(d.path()).reader(), floor)
            .map(|_| ())
    };
    let bad = Err(BuildError::GovernedFloor {
        approved_ns: DEADLINE_NS,
    });
    assert_eq!(turn_on(0), bad);
    assert_eq!(turn_on(DEADLINE_NS + 1), bad);
    assert_eq!(turn_on(DEADLINE_NS), Ok(()));
}

/// One request to the live service; the reply must be 200.
fn post(port: u16, token: &str, path: &str, body: &Value) -> Value {
    use std::io::{Read, Write};
    let body = body.to_string();
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        c,
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut text = String::new();
    c.read_to_string(&mut text).unwrap();
    assert!(text.split(' ').nth(1) == Some("200"), "{path}: {text}");
    serde_json::from_str(text.split_once("\r\n\r\n").unwrap().1).unwrap()
}

/// The whole path with nothing standing in for anything: the real governance
/// service (`experimental`, scripts/adjudication_server.py) over loopback HTTP,
/// the real reader, the real kernel, a real child process. Run by hand:
///
/// ```text
/// ADJUDICATION_OPERATOR_TOKENS=alice=<token> python scripts/adjudication_server.py   # on a fresh state folder
/// GOVERNED_E2E_PORT=<port> GOVERNED_E2E_TOKEN=<token> cargo test -p stack-admission \
///     --test governed_deadline -- --ignored --nocapture live
/// ```
#[test]
#[ignore = "needs a running governance service"]
fn live_service_to_dead_process() {
    let port: u16 = std::env::var("GOVERNED_E2E_PORT").unwrap().parse().unwrap();
    let token = std::env::var("GOVERNED_E2E_TOKEN").unwrap();
    let id = "stack.agent.agent-7.deadline_ns";
    let dir = TempDir::new("gov-live");
    let reader = |port: u16, saved: &str| {
        let source = HttpSource {
            host: "127.0.0.1".into(),
            port,
            token: Some(token.clone()),
            timeout: Duration::from_secs(2),
        };
        let limits = GovernedLimits::new(source, Duration::ZERO);
        Box::new(GovernedDeadlineSource(
            limits.with_snapshot(dir.path().join(saved)),
        ))
    };
    let turn_on = |mut h: Harness, port, saved: &str| {
        h.admission = h
            .admission
            .with_supervised_executor(test_executor())
            .with_governed_deadlines(reader(port, saved), FLOOR)
            .unwrap();
        h
    };
    let run = |h: &Harness, what: &str, want_ms: u64| {
        let lived = killed_after(h, &named());
        println!(
            "observed: {what}: want {want_ms} ms, killed after {} ms",
            lived / MS
        );
        assert!(
            (want_ms * MS..want_ms * MS + SLACK).contains(&lived),
            "{what}"
        );
    };
    let kernel = TempDir::new("gov-live-1");
    let h = Builder::new(kernel.path())
        .policy(approved_policy())
        .start();
    let h = turn_on(h, port, "saved.json");
    run(&h, "nothing governed yet", 3000);
    post(
        port,
        &token,
        "/boundaries",
        &json!({"boundary_id": id, "initial_limit": APPROVED}),
    );
    let tighten = json!({"boundary_id": id, "new_limit": 700 * MS, "source": "e2e", "reason": "phase 2 test"});
    assert_eq!(
        post(port, &token, "/signals/tighten", &tighten)["status"],
        "applied"
    );
    run(&h, "tightened", 700);
    let ask = json!({"boundary_id": id, "new_limit": 1200 * MS, "requested_by": "e2e", "source": "e2e", "reason": "phase 2 test"});
    let asked = post(port, &token, "/signals/loosen-request", &ask);
    run(&h, "a raise was asked for, nobody approved it", 700);
    let decide = format!(
        "/proposals/{}/decide",
        asked["proposal_id"].as_str().unwrap()
    );
    post(
        port,
        &token,
        &decide,
        &json!({"decision": "approve_loosen", "rationale": "phase 2 test"}),
    );
    run(&h, "alice approved the raise", 1200);

    // New kernels that cannot reach the service: one kept its saved limits, one lost them.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let kernel = TempDir::new("gov-live-2");
    let h = Builder::new(kernel.path())
        .policy(approved_policy())
        .start();
    let h = turn_on(h, closed, "saved.json");
    run(&h, "restarted, service down, limits saved", 1200);
    let kernel = TempDir::new("gov-live-3");
    let h = Builder::new(kernel.path())
        .policy(approved_policy())
        .start();
    let h = turn_on(h, closed, "lost.json");
    let r = h.refusal(honest_payload(&named(), "spin"));
    println!(
        "observed: restarted, service down, limits lost: {}",
        r.reason
    );
    assert_eq!(r.reason, RefusalReason::DeadlineUnknown("agent-7".into()));
}
