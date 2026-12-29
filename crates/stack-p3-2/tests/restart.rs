//! P3-2 Phase 4, restarts: whatever a kernel enforced before it stopped, the next one enforces it, something shorter,
//! or says it does not know. Never something longer.
#![cfg(unix)]
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use stack_p3_2::governed_limits::{
    DeadlineReading, GovernedLimits, LimitNotSaved, LimitSource, UnknownLimit,
};
use stack_p3_2::LimitKind;

type Answer = Result<Option<Value>, String>;

#[derive(Clone)]
struct Says(Arc<Mutex<Answer>>);
impl Says {
    fn new(a: Answer) -> Self {
        Self(Arc::new(Mutex::new(a)))
    }
    fn now(&self, a: Answer) {
        *self.0.lock().unwrap() = a;
    }
}
impl LimitSource for Says {
    fn fetch(&self, _: &str) -> Answer {
        self.0.lock().unwrap().clone()
    }
}

fn limit(ns: u64, version: u64) -> Answer {
    Ok(Some(
        json!({"limit": ns, "version": version, "last_raise": null}),
    ))
}
fn raised(ns: u64, version: u64) -> Answer {
    Ok(Some(
        json!({"limit": ns, "version": version, "last_raise": {"version": version, "limit": ns,
        "approval_id": "g-1", "approved_by": "alice", "approver_verified": true}}),
    ))
}
fn down() -> Answer {
    Err("down".into())
}

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("gl-restart-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }
    fn file(&self) -> PathBuf {
        self.0.join("saved.json")
    }
    /// Saving needs `saved.tmp`. A directory of that name makes every save fail, for root as well.
    fn break_saving(&self) {
        std::fs::create_dir(self.0.join("saved.tmp")).unwrap();
    }
    fn mend_saving(&self) {
        std::fs::remove_dir(self.0.join("saved.tmp")).unwrap();
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn kernel(says: &Says, saved: &Path) -> GovernedLimits<Says> {
    GovernedLimits::new(says.clone(), Duration::ZERO).with_snapshot(saved)
}
fn value(r: Result<DeadlineReading, stack_p3_2::governed_limits::NoReading>) -> Option<u64> {
    r.unwrap().limit_ns
}

#[test]
fn a_tighter_limit_that_cannot_be_saved_holds_its_agent_until_it_can() {
    let d = Dir::new("hold");
    let s = Says::new(limit(900, 2));
    let g = kernel(&s, &d.file());
    assert_eq!(value(g.governed_deadline("a")), Some(900));
    assert_eq!(value(g.governed_deadline("b")), Some(900));

    d.break_saving();
    s.now(limit(400, 3));
    assert_eq!(g.governed_deadline("a"), Err(LimitNotSaved));
    assert_eq!(g.governed_deadline("a"), Err(LimitNotSaved), "still");
    s.now(down());
    assert_eq!(
        g.governed_deadline("a"),
        Err(LimitNotSaved),
        "service down too"
    );
    assert_eq!(
        value(g.governed_deadline("b")),
        Some(900),
        "its limit is saved"
    );
    let n = g.stats();
    assert_eq!(n.held_not_saved, 3);
    assert!(n.snapshot_write_errors >= 3);

    assert_eq!(n.not_saved_now, 1);

    // A restart in the middle of it, service still down: not the old 900. Nobody's limit is known, so all are held.
    let next = kernel(&s, &d.file());
    assert_eq!(next.governed_deadline("a"), Err(UnknownLimit));
    assert_eq!(next.governed_deadline("b"), Err(UnknownLimit));

    d.mend_saving();
    assert_eq!(
        value(g.governed_deadline("a")),
        Some(400),
        "no service needed"
    );
    assert_eq!(g.stats().not_saved_now, 0);
    assert_eq!(
        value(kernel(&s, &d.file()).governed_deadline("a")),
        Some(400)
    );
}

#[test]
fn a_first_limit_that_cannot_be_saved_is_held_and_nothing_governed_is_not() {
    let d = Dir::new("first");
    d.break_saving();
    let s = Says::new(Ok(None));
    let g = kernel(&s, &d.file());
    assert_eq!(
        value(g.governed_deadline("a")),
        None,
        "there is nothing to save"
    );
    s.now(limit(400, 1));
    assert_eq!(g.governed_deadline("a"), Err(LimitNotSaved));
    // The cooperative reader never stops work: it applies the tighter value.
    assert_eq!(g.effective("a", LimitKind::DeadlineNs, 1000), 400);
}

#[test]
fn an_approved_raise_that_cannot_be_saved_runs_and_the_tightening_after_it_is_held() {
    let d = Dir::new("raise");
    let s = Says::new(limit(500, 2));
    let g = kernel(&s, &d.file());
    g.governed_deadline("a").unwrap();
    d.break_saving();
    s.now(raised(900, 3));
    assert_eq!(
        value(g.governed_deadline("a")),
        Some(900),
        "a restart gives the shorter 500"
    );
    // The failed save may have reached the disk, so 900 may come back: 700 is not safe.
    s.now(limit(700, 4));
    assert_eq!(g.governed_deadline("a"), Err(LimitNotSaved));
}

#[test]
fn a_failed_save_that_could_only_shorten_a_limit_keeps_the_file() {
    let d = Dir::new("keep");
    let s = Says::new(limit(500, 2));
    let g = kernel(&s, &d.file());
    g.governed_deadline("a").unwrap();
    d.break_saving();
    s.now(raised(900, 3));
    assert_eq!(value(g.governed_deadline("a")), Some(900));
    s.now(limit(700, 1));
    assert_eq!(
        g.governed_deadline("new"),
        Err(LimitNotSaved),
        "a first limit, not in the file"
    );
    s.now(down());
    assert_eq!(
        value(kernel(&s, &d.file()).governed_deadline("a")),
        Some(500)
    );
}

#[test]
fn without_a_file_for_saved_limits_nothing_is_held_for_it() {
    let g = GovernedLimits::new(Says::new(limit(400, 1)), Duration::ZERO);
    assert_eq!(value(g.governed_deadline("a")), Some(400));
}

/// Tightens a little with every answer.
struct Tightens(Mutex<u64>);
impl LimitSource for Tightens {
    fn fetch(&self, _: &str) -> Answer {
        let mut n = self.0.lock().unwrap();
        *n += 1;
        limit(1_000_000_000 - *n, *n)
    }
}

/// Not a test of its own: the kernel that `a_kernel_killed_at_any_moment...` starts and kills. It prints each limit
/// once it may be enforced.
#[test]
fn child_that_keeps_getting_tighter_limits() {
    let Some(saved) = std::env::var_os("RESTART_TEST_SAVED") else {
        return;
    };
    let g = GovernedLimits::new(Tightens(Mutex::new(0)), Duration::ZERO).with_snapshot(saved);
    loop {
        println!(
            "limit={}",
            g.governed_deadline("a").unwrap().limit_ns.unwrap()
        );
    }
}

#[test]
fn a_kernel_killed_at_any_moment_never_comes_back_with_a_longer_limit() {
    let mut enforced = 0;
    for round in 0..25u64 {
        let d = Dir::new(&format!("kill-{round}"));
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "child_that_keeps_getting_tighter_limits",
                "--nocapture",
            ])
            .env("RESTART_TEST_SAVED", d.file())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        let reader = std::thread::spawn(move || {
            out.lines()
                .map_while(Result::ok)
                .filter_map(|l| l.split("limit=").nth(1)?.parse::<u64>().ok())
                .last()
        });
        std::thread::sleep(Duration::from_millis(20 + 7 * round));
        child.kill().unwrap(); // SIGKILL: no chance to tidy up
        child.wait().unwrap();
        let last = reader.join().unwrap();
        match (
            kernel(&Says::new(down()), &d.file()).governed_deadline("a"),
            last,
        ) {
            (Ok(r), Some(last)) => {
                assert!(r.limit_ns.unwrap() <= last, "{r:?} after enforcing {last}");
                assert!(!r.confirmed);
                enforced += 1;
            }
            (Ok(_), None) => {} // saved, killed before it said so
            (Err(e), last) => assert_eq!(
                (e, last),
                (UnknownLimit, None),
                "it had a limit and lost it"
            ),
        }
    }
    assert!(
        enforced >= 10,
        "only {enforced} of 25 kernels lived long enough to show anything"
    );
}
