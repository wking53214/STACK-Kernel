//! P3-2 deadline contract v1, Phase 3: what really happened to a governed run
//! reaches the governance service, once, and nothing goes missing quietly.
//!
//! The kernel, the worker and the run record are real. The service is a small
//! stand-in that saves positions as the real one does; `live_loop` runs against
//! the real one. Every key is a TEST FIXTURE (tests/common/mod.rs).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::governed::{Service as Limits, *};
use common::*;
use serde_json::{json, Value};
use stack_admission::admission::{CancelToken, CancellableExecutor};
use stack_admission::{
    AdmissionResult, ExecutionLimits, Executor, ExecutorError, ObservedRun, RunOutcome, RunReport,
    WorkerKind,
};
use stack_authority::AuthorizedAction;
use stack_governed_deadline::report::{Address, ReportError, Reporter, Service, OVERDUE_GRACE_MS};
use stack_receipt::{ExitObserved, FrameStatus, Observed, Outcome};

/// What the stand-in does with the next batch.
#[derive(Clone, Copy, PartialEq)]
enum Mood {
    Fine,
    /// Saves the batch, then dies before answering.
    LosesTheAnswer,
    /// Dies before saving.
    LosesTheBatch,
}

struct Stand {
    saved: Value,
    taken: Vec<Value>,
    mood: Mood,
}

/// The stand-in for the governance service.
struct Governor {
    port: u16,
    state: Arc<Mutex<Stand>>,
}

fn request(c: &mut TcpStream) -> (String, String) {
    let (mut raw, mut buf) = (Vec::new(), [0u8; 65536]);
    loop {
        let n = c.read(&mut buf).unwrap();
        raw.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&raw).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let want: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .map_or(0, |v| v.parse().unwrap());
            if body.len() >= want {
                return (head.to_owned(), body.to_owned());
            }
        }
        assert!(n > 0, "the request was cut short");
    }
}

impl Governor {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(Stand {
            saved: json!({"segment": 1, "position": 0, "fingerprint": ""}),
            taken: Vec::new(),
            mood: Mood::Fine,
        }));
        let shared = Arc::clone(&state);
        std::thread::spawn(move || {
            for c in listener.incoming() {
                let mut c = c.unwrap();
                let (head, body) = request(&mut c);
                let mut s = shared.lock().unwrap();
                let (code, reply) = if head.starts_with("GET /deadline-events?kernel_id=") {
                    (200, s.saved.clone())
                } else {
                    let b: Value = serde_json::from_str(&body).unwrap();
                    let mood = std::mem::replace(&mut s.mood, Mood::Fine);
                    if mood == Mood::LosesTheBatch {
                        continue;
                    }
                    if b["from"] == s.saved {
                        s.saved = b["to"].clone();
                        s.taken.push(b);
                        if mood == Mood::LosesTheAnswer {
                            continue;
                        }
                        (200, json!({"saved": s.saved, "duplicate": false}))
                    } else {
                        (409, json!({"expected": s.saved}))
                    }
                };
                let reply = reply.to_string();
                let _ = write!(
                    c,
                    "HTTP/1.1 {code} X\r\nContent-Length: {}\r\n\r\n{reply}",
                    reply.len()
                );
            }
        });
        Self { port, state }
    }
    fn next(&self, mood: Mood) {
        self.state.lock().unwrap().mood = mood;
    }
    fn taken(&self) -> Vec<Value> {
        self.state.lock().unwrap().taken.clone()
    }
    fn events(&self) -> Vec<Value> {
        self.taken()
            .iter()
            .flat_map(|b| b["events"].as_array().unwrap().clone())
            .collect()
    }
    /// How many of agent-7's runs ended this way, over everything taken.
    fn count(&self, end: &str) -> u64 {
        self.taken()
            .iter()
            .flat_map(|b| b["agents"].as_array().unwrap().clone())
            .filter(|r| r["agent_id"] == "agent-7")
            .map(|r| r[end].as_u64().unwrap())
            .sum()
    }
    fn last_row(&self) -> Value {
        self.taken().last().unwrap()["agents"][0].clone()
    }
}

fn reporter(dir: &Path, port: u16) -> Reporter {
    Reporter {
        log: receipts_path(dir),
        archive: Some(dir.join("archive")),
        kernel_id: KERNEL.into(),
        keys: vec![receipt_public_key(KERNEL)],
        service: Service {
            address: Address::Loopback(port),
            token: Some("reporter-token".into()),
            timeout: Duration::from_secs(5),
        },
        max_runs: 500,
    }
}

/// Reports until there is nothing left; returns how many batches it took.
fn drain(r: &Reporter, now_ms: u64) -> Result<usize, ReportError> {
    let mut n = 1;
    while r.report(now_ms)?.more {
        n += 1;
    }
    Ok(n)
}

fn setup(label: &str, limit_ms: u64) -> (TempDir, Harness, Governor, Reporter) {
    let dir = TempDir::new(label);
    std::fs::create_dir_all(dir.path().join("archive")).unwrap();
    let s = Limits::new(dir.path());
    s.says(limit(limit_ms * MS, 2));
    let h = governed(dir.path(), approved_policy(), &s);
    let g = Governor::start();
    let r = reporter(dir.path(), g.port);
    (dir, h, g, r)
}

fn run(h: &Harness, op: &str) -> AdmissionResult {
    h.process(honest_payload(&named(), op))
}

/// A run whose result the test reads from what was reported.
fn go(h: &Harness, op: &str) {
    let _ = run(h, op);
}

#[test]
fn a_real_kill_becomes_exactly_one_event_with_its_facts() {
    let (_dir, h, g, r) = setup("rep-kill", 200);
    go(&h, "spin");
    assert_eq!(drain(&r, h.now()).unwrap(), 1);
    assert_eq!(
        drain(&r, h.now()).unwrap(),
        1,
        "a report also when nothing is new"
    );
    let events = g.events();
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(
        (&e["outcome"], &e["origin"], &e["agent_id"]),
        (&json!("killed"), &json!("supervisor"), &json!("agent-7"))
    );
    assert_eq!(
        (&e["approved_ns"], &e["governed_ns"], &e["applied_ns"]),
        (&json!(APPROVED), &json!(200 * MS), &json!(200 * MS))
    );
    assert!(e["elapsed_ns"].as_u64().unwrap() >= 200 * MS);
    assert_eq!(e["permit"].as_str().unwrap().len(), 64);
    let quiet = &g.taken()[1];
    assert_eq!(
        (&quiet["from"], &quiet["agents"]),
        (&quiet["to"], &json!([]))
    );
}

#[test]
fn every_other_end_is_counted_and_is_not_an_event() {
    let (_dir, h, g, r) = setup("rep-ends", 1500);
    for op in ["echo", "crash", "exit", "forbidden", "echo"] {
        go(&h, op);
    }
    let _ = h.process(honest_payload(&all_pass(), "echo")); // refused: it names no agent
    drain(&r, h.now()).unwrap();
    assert!(g.events().is_empty());
    let row = g.last_row();
    assert_eq!(
        (&row["finished"], &row["failed"], &row["last_end"]),
        (&json!(2), &json!(3), &json!("finished"))
    );
    assert!(row["finished_median_ns"].as_u64().unwrap() > 0);
}

/// Says the deadline passed and the kill worked, after a cancel came in: what the
/// supervisor reports when a revocation lands right at the deadline.
#[derive(Debug)]
struct CancelledAtTheDeadline {
    cancel: bool,
}

impl Executor for CancelledAtTheDeadline {
    fn run(
        &self,
        _: WorkerKind,
        _: &ExecutionLimits,
        _: &[u8],
    ) -> Result<RunReport, ExecutorError> {
        unreachable!()
    }
    fn worker_binding(
        &self,
        k: WorkerKind,
        l: &ExecutionLimits,
    ) -> Option<stack_receipt::WorkerBinding> {
        test_executor().worker_binding(k, l)
    }
}

impl CancellableExecutor for CancelledAtTheDeadline {
    fn run_cancellable_observed(
        &self,
        _: &AuthorizedAction,
        _: WorkerKind,
        limits: &ExecutionLimits,
        _: &[u8],
        cancel: &CancelToken,
    ) -> Result<ObservedRun, ExecutorError> {
        if self.cancel {
            cancel.cancel();
        }
        Ok(ObservedRun {
            report: RunReport {
                outcome: RunOutcome::TimedOut,
                elapsed_ns: limits.wall_clock_deadline_ns + MS,
                deadline_fired: true,
            },
            observed: Some(Observed {
                exit: ExitObserved::KilledBySupervisor { signal: 9 },
                frame: FrameStatus::Missing,
            }),
        })
    }
}

#[test]
fn a_cancel_that_lands_at_the_deadline_is_a_cancel() {
    for cancel in [true, false] {
        let (_dir, mut h, g, r) = setup("rep-cancel", 200);
        let e = CancelledAtTheDeadline { cancel };
        h.admission = h.admission.with_cancellable_executor(Box::new(e));
        let AdmissionResult::Unsuccessful(u) = run(&h, "spin") else {
            panic!()
        };
        let want = if cancel {
            Outcome::Terminated { signal: 9 }
        } else {
            Outcome::TimedOut
        };
        assert_eq!(u.outcome, want);
        drain(&r, h.now()).unwrap();
        assert_eq!(g.events().len(), usize::from(!cancel));
        assert_eq!(g.count("cancelled"), u64::from(cancel));
        let v = h.verify_log(stack_receipt::Expectations::default());
        assert!(v.executions[0].findings.is_empty(), "{}", v.to_json());
    }
}

#[test]
fn a_crash_between_saving_and_answering_repeats_nothing_and_loses_nothing() {
    let (_dir, h, g, r) = setup("rep-crash", 150);
    go(&h, "spin");
    g.next(Mood::LosesTheAnswer);
    assert!(matches!(r.report(h.now()), Err(ReportError::Service(_))));
    go(&h, "spin");
    g.next(Mood::LosesTheBatch);
    assert!(matches!(r.report(h.now()), Err(ReportError::Service(_))));
    go(&h, "echo");
    drain(&r, h.now()).unwrap();
    let ids: std::collections::BTreeSet<String> = g
        .events()
        .iter()
        .map(|e| e["event_id"].to_string())
        .collect();
    assert_eq!(
        (g.events().len(), ids.len(), g.count("finished")),
        (2, 2, 1)
    );
}

#[test]
fn everything_waits_for_a_service_that_was_away_and_arrives_in_small_batches() {
    let (_dir, h, g, mut r) = setup("rep-away", 120);
    for op in ["spin", "echo", "spin", "echo", "spin"] {
        go(&h, op);
    }
    let there = std::mem::replace(&mut r.service.address, Address::Loopback(1));
    assert!(matches!(r.report(h.now()), Err(ReportError::Service(_))));
    r.service.address = there;
    r.max_runs = 2;
    assert_eq!(drain(&r, h.now()).unwrap(), 3);
    assert_eq!(
        (g.count("killed"), g.count("finished"), g.events().len()),
        (3, 2, 3)
    );
    let taken = g.taken();
    for w in taken.windows(2) {
        assert_eq!(w[0]["to"], w[1]["from"]);
    }
}

#[test]
fn a_run_in_progress_is_reported_open_and_one_that_never_closes_overdue() {
    let (_dir, h, g, r) = setup("rep-open", 900);
    std::thread::scope(|t| {
        let going = t.spawn(|| run(&h, "spin"));
        while h.admission.in_flight() == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        drain(&r, h.now()).unwrap();
        let row = g.last_row();
        assert_eq!(
            (&row["open"], &row["overdue"], &row["last_end"]),
            (&json!(1), &json!(0), &Value::Null)
        );
        drain(&r, h.now() + 900 + OVERDUE_GRACE_MS + 1).unwrap(); // the kernel died, say
        assert_eq!(g.last_row()["overdue"], json!(1));
        let _ = going.join().unwrap();
    });
    drain(&r, h.now()).unwrap();
    let row = g.last_row();
    assert_eq!((&row["open"], &row["killed"]), (&json!(0), &json!(1)));
}

#[test]
fn a_changed_foreign_or_unsigned_record_is_not_reported() {
    let (dir, h, g, r) = setup("rep-changed", 150);
    let empty = std::fs::read(receipts_path(dir.path())).unwrap();
    go(&h, "echo");
    drain(&r, h.now()).unwrap();
    let n = g.taken().len();
    let mut other_key = reporter(dir.path(), g.port);
    other_key.keys = vec![receipt_public_key("somebody else")];
    go(&h, "echo");
    assert!(matches!(
        other_key.report(h.now()),
        Err(ReportError::Log(_))
    ));
    let mut other_kernel = reporter(dir.path(), g.port);
    other_kernel.kernel_id = "kernel-b".into();
    assert!(matches!(
        other_kernel.report(h.now()),
        Err(ReportError::Log(_))
    ));
    // The record was put back to an earlier state.
    let copy = dir.path().join("rolled-back.log");
    std::fs::write(&copy, empty).unwrap();
    let mut rolled = reporter(dir.path(), g.port);
    rolled.log = copy;
    assert!(matches!(
        rolled.report(h.now()),
        Err(ReportError::Changed(_))
    ));
    assert_eq!(g.taken().len(), n, "nothing was sent");
    drain(&r, h.now()).unwrap();
    assert_eq!(g.count("finished"), 2);
}

/// Retires the stopped kernel's log into `dir/archive`.
fn retire(dir: &Path, now: u64) {
    let keys = [receipt_public_key(KERNEL)];
    let archive: PathBuf = dir.join("archive");
    // A worker another test forks at this instant can hold the lock for a moment.
    let begun = std::time::Instant::now();
    while let Err(e) =
        stack_receipt::rotate::retire(&receipts_path(dir), &archive, KERNEL, &keys, now)
    {
        assert!(begun.elapsed() < Duration::from_secs(10), "{e}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_run_left_open_in_a_retired_log_is_counted_as_unknown() {
    let dir = TempDir::new("rep-abandoned");
    std::fs::create_dir_all(dir.path().join("archive")).unwrap();
    let s = Limits::new(dir.path());
    s.says(limit(150 * MS, 2));
    // The fourth record, the run's end, cannot be written.
    let mut h = Builder::new(dir.path())
        .policy(approved_policy())
        .receipt_log(Box::new(FailingFileLog::open(dir.path(), &[4])))
        .start();
    h.admission = h
        .admission
        .with_governed_deadlines(s.reader(), FLOOR)
        .unwrap();
    assert!(matches!(run(&h, "spin"), AdmissionResult::TerminalLost(_)));
    let (g, now) = (Governor::start(), h.now());
    let r = reporter(dir.path(), g.port);
    drain(&r, now).unwrap();
    assert_eq!(
        (g.last_row()["open"].clone(), g.count("unknown")),
        (json!(1), 0)
    );
    drop(h.admission);
    retire(dir.path(), now);
    // The next log does not exist yet, so this ends in an error, after the move.
    assert!(matches!(drain(&r, now), Err(ReportError::Log(_))));
    assert_eq!(g.last_row()["last_end"], json!("unknown"));
    assert_eq!((g.count("unknown"), g.events().len()), (1, 0));
}

#[test]
fn retiring_a_full_log_loses_nothing_and_repeats_nothing() {
    let (dir, h, g, r) = setup("rep-retire", 120);
    go(&h, "spin");
    drain(&r, h.now()).unwrap();
    go(&h, "spin"); // not reported before the log is retired
    let now = h.now();
    drop(h.admission);
    retire(dir.path(), now);
    let mut h = Builder::restarting(dir.path(), now)
        .policy(approved_policy())
        .start_after_release();
    h.set_next_seq(50);
    h.admission = h
        .admission
        .with_governed_deadlines(Limits::new(dir.path()).reader(), FLOOR)
        .unwrap();
    go(&h, "spin");
    drain(&r, h.now()).unwrap();
    assert_eq!((g.events().len(), g.count("killed")), (3, 3));
    assert_eq!(g.taken().last().unwrap()["to"]["segment"], json!(2));
    // Without the archive the sender cannot know which file this is, and says so.
    let mut lost = reporter(dir.path(), g.port);
    lost.archive = None;
    assert!(matches!(lost.report(h.now()), Err(ReportError::Log(_))));
}

fn http(port: u16, token: &str, method: &str, path: &str, body: &Value) -> Value {
    let body = body.to_string();
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        c,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut text = String::new();
    c.read_to_string(&mut text).unwrap();
    assert!(text.split(' ').nth(1) == Some("200"), "{path}: {text}");
    serde_json::from_str(text.split_once("\r\n\r\n").unwrap().1).unwrap()
}

/// The whole loop with nothing standing in for anything: real kills are reported
/// to the real service, it recommends a tighter deadline, a person approves, and
/// the next real process is killed sooner. Run by hand:
///
/// ```text
/// ADJUDICATION_OPERATOR_TOKENS=alice=<A> ADJUDICATION_SOURCE_TOKENS=reporter=<R> ADJUDICATION_ADVISORY=1
///   ADJUDICATION_AUDIT_LOG=<file> ADJUDICATION_DEADLINE_STATE=<file> ADJUDICATION_DEADLINE_MAX_AGE_S=2
///   python scripts/adjudication_server.py <port>      # in `experimental`, on a fresh folder
/// GOVERNED_E2E_PORT=<port> GOVERNED_E2E_TOKEN=<A> GOVERNED_E2E_REPORTER=<R>
///   cargo test -p stack-admission --test deadline_report -- --ignored --nocapture live
/// ```
#[test]
#[ignore = "needs a running governance service"]
fn live_loop_from_real_kills_to_a_shorter_deadline() {
    use stack_governed_deadline::GovernedDeadlineSource;
    use stack_p3_2::governed_limits::{GovernedLimits, HttpSource};
    let var = |k: &str| std::env::var(k).unwrap();
    let port: u16 = var("GOVERNED_E2E_PORT").parse().unwrap();
    let (alice, rep) = (var("GOVERNED_E2E_TOKEN"), var("GOVERNED_E2E_REPORTER"));
    let dir = TempDir::new("rep-live");
    let source = HttpSource {
        host: "127.0.0.1".into(),
        port,
        token: Some(rep.clone()),
        timeout: Duration::from_secs(2),
    };
    let mut p = policy();
    p.limits = ExecutionLimits::with_deadline_ns(1000 * MS);
    let mut h = Builder::new(dir.path()).policy(p).start();
    h.admission = h
        .admission
        .with_supervised_executor(test_executor())
        .with_governed_deadlines(
            Box::new(GovernedDeadlineSource(GovernedLimits::new(
                source,
                Duration::ZERO,
            ))),
            FLOOR,
        )
        .unwrap();
    let mut r = reporter(dir.path(), port);
    r.service.token = Some(rep.clone());
    let state = |what: &str| {
        let s = http(port, &rep, "GET", "/deadline-status", &json!({}));
        let row = s["supervisor"][KERNEL]["agents"]["agent-7"].clone();
        println!(
            "observed: {what}: state {}, killed {}, why {}",
            row["state"], row["killed"], row["why"]
        );
        row
    };
    let lived = |h: &Harness| match run(h, "spin") {
        AdmissionResult::Unsuccessful(u) => u.elapsed_ns / MS,
        other => panic!("{other:?}"),
    };
    for n in 1..=5 {
        println!(
            "observed: kill {n} after {} ms (approved 1000 ms)",
            lived(&h)
        );
        r.report(h.now()).unwrap();
        r.report(h.now()).unwrap();
    }
    let row = state("five kills reported");
    assert_eq!(
        (&row["state"], &row["killed"]),
        (&json!("healthy"), &json!(5))
    );
    let still = lived(&h);
    println!("observed: recommended only, nobody approved: killed after {still} ms");
    assert!(still >= 1000);
    let waiting = http(port, &alice, "GET", "/proposals/pending", &json!({}));
    let list = waiting["pending"]
        .as_array()
        .or(waiting["proposals"].as_array())
        .or(waiting.as_array())
        .unwrap()
        .clone();
    assert_eq!(list.len(), 1, "{waiting}");
    let path = format!(
        "/proposals/{}/decide",
        list[0]["proposal_id"].as_str().unwrap()
    );
    http(
        port,
        &alice,
        "POST",
        &path,
        &json!({"decision": "approve", "rationale": "phase 3 test"}),
    );
    let sooner = lived(&h);
    println!("observed: alice approved: killed after {sooner} ms");
    assert!((900..1000).contains(&sooner), "{sooner}");
    r.report(h.now()).unwrap();
    assert_eq!(state("after the shorter kill")["killed"], json!(7));
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(state("the reporter went silent")["state"], json!("unknown"));
    r.report(h.now()).unwrap();
    assert_eq!(state("it is back")["state"], json!("healthy"));
}
