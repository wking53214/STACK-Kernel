//! P3-2 Phase 4, a slow governance service: it delays the agent being asked about and nobody else, one time limit
//! covers the whole exchange, and the number of open questions is bounded.
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use stack_p3_2::governed_limits::{
    boundary_id, DeadlineReading, GovernedLimits, HttpSource, LimitSource, UnknownLimit,
    AGENT_CACHE_LIMIT, OPEN_QUESTION_LIMIT,
};
use stack_p3_2::LimitKind;

/// Far more than an answer from memory takes, far less than anything here waits for when it is stuck.
const SOON: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Desk {
    stuck: Vec<String>,          // questions about these ids wait
    asked: HashMap<String, u32>, // questions so far, by id
    open: HashMap<String, u32>,  // questions open now, by id
    answers: HashMap<String, Result<Option<Value>, String>>,
}

/// A service that is stuck for some agents. Asks are counted; anything it has no answer for is "nothing governed".
#[derive(Clone, Default)]
struct Service(Arc<(Mutex<Desk>, Condvar)>);

impl Service {
    fn id(agent: &str) -> String {
        boundary_id(agent, LimitKind::DeadlineNs)
    }
    fn stick(&self, agent: &str) {
        self.0 .0.lock().unwrap().stuck.push(Self::id(agent));
    }
    fn release(&self) {
        self.0 .0.lock().unwrap().stuck.clear();
        self.0 .1.notify_all();
    }
    fn answers(&self, agent: &str, a: Result<Option<Value>, String>) {
        self.0 .0.lock().unwrap().answers.insert(Self::id(agent), a);
    }
    fn asked(&self, agent: &str) -> u32 {
        *self
            .0
             .0
            .lock()
            .unwrap()
            .asked
            .get(&Self::id(agent))
            .unwrap_or(&0)
    }
    fn open(&self) -> usize {
        self.0 .0.lock().unwrap().open.values().sum::<u32>() as usize
    }
    fn wait_until_open(&self, n: usize) {
        let t = Instant::now();
        while self.open() < n {
            assert!(t.elapsed() < SOON, "{} of {n} questions open", self.open());
            thread::sleep(Duration::from_millis(2));
        }
    }
}

impl LimitSource for Service {
    fn fetch(&self, id: &str) -> Result<Option<Value>, String> {
        let mut d = self.0 .0.lock().unwrap();
        *d.asked.entry(id.into()).or_default() += 1;
        *d.open.entry(id.into()).or_default() += 1;
        let mut d = self
            .0
             .1
            .wait_while(d, |d| d.stuck.iter().any(|s| s == id))
            .unwrap();
        *d.open.get_mut(id).unwrap() -= 1;
        d.answers.get(id).cloned().unwrap_or(Ok(None))
    }
}

fn limit(ns: u64, version: u64) -> Value {
    json!({"limit": ns, "version": version, "last_raise": null})
}
fn read(limit_ns: Option<u64>, version: u64, confirmed: bool) -> DeadlineReading {
    DeadlineReading {
        limit_ns,
        version,
        confirmed,
    }
}

/// Runs `check` while the service is stuck on `agent`, and lets go of it whatever happens.
fn while_stuck(s: &Service, g: &GovernedLimits<Service>, agent: &str, check: impl FnOnce()) {
    s.stick(agent);
    thread::scope(|t| {
        t.spawn(|| g.governed_deadline(agent));
        s.wait_until_open(1);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(check));
        s.release();
        if let Err(e) = r {
            std::panic::resume_unwind(e);
        }
    });
}

/// `f` on a thread of its own, so that being blocked is a failed test and not a hung one.
fn soon<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || tx.send(f()));
    rx.recv_timeout(SOON)
        .unwrap_or_else(|_| panic!("{what} was blocked"))
}

#[test]
fn one_agents_stuck_question_delays_nobody_else_and_the_counters_stay_readable() {
    let s = Service::default();
    let g = Arc::new(GovernedLimits::new(s.clone(), Duration::ZERO));
    while_stuck(&s, &g.clone(), "slow", || {
        for i in 0..20 {
            let (g, agent) = (g.clone(), format!("agent-{i}"));
            let r = soon(&agent.clone(), move || g.governed_deadline(&agent));
            assert_eq!(r, Ok(read(None, 0, true)));
        }
        // The cooperative reader too, and the counters.
        let h = g.clone();
        let v = soon("effective", move || {
            h.effective("another", LimitKind::DeadlineNs, 1000)
        });
        assert_eq!(v, 1000);
        let h = g.clone();
        assert_eq!(soon("stats", move || h.stats()).fetched, 21);
    });
}

#[test]
fn two_runs_of_one_agent_ask_once_and_get_the_same_answer() {
    for (answer, want) in [
        (Ok(Some(limit(500, 2))), Ok(read(Some(500), 2, true))),
        // No answer is shared as well, or a queue of runs would wait out one timeout after the other.
        (Err("down".to_string()), Err(UnknownLimit)),
    ] {
        let s = Service::default();
        s.answers("a", answer);
        s.stick("a");
        let g = GovernedLimits::new(s.clone(), Duration::ZERO);
        thread::scope(|t| {
            let first = t.spawn(|| g.governed_deadline("a"));
            s.wait_until_open(1);
            let more: Vec<_> = (0..8)
                .map(|_| t.spawn(|| g.governed_deadline("a")))
                .collect();
            thread::sleep(Duration::from_millis(200)); // long enough for all of them to be waiting
            s.release();
            assert_eq!(first.join().unwrap(), want);
            for m in more {
                assert_eq!(m.join().unwrap(), want);
            }
        });
        assert_eq!(s.asked("a"), 1);
        // With no caching asked for, the next run asks again.
        assert_eq!(g.governed_deadline("a"), want);
        assert_eq!(s.asked("a"), 2);
    }
}

#[test]
fn one_agent_never_has_two_questions_open_so_an_older_answer_cannot_arrive_last() {
    /// Takes a moment to answer, so that two questions at once would overlap.
    #[derive(Default)]
    struct Overlap(AtomicU32, AtomicU32);
    impl LimitSource for Overlap {
        fn fetch(&self, _: &str) -> Result<Option<Value>, String> {
            self.1.fetch_max(self.0.fetch_add(1, SeqCst) + 1, SeqCst);
            thread::sleep(Duration::from_millis(1));
            self.0.fetch_sub(1, SeqCst);
            Ok(Some(limit(500, 2)))
        }
    }
    let g = GovernedLimits::new(Overlap::default(), Duration::ZERO);
    thread::scope(|t| {
        for _ in 0..8 {
            t.spawn(|| {
                for _ in 0..50 {
                    assert_eq!(g.governed_deadline("a").unwrap().limit_ns, Some(500));
                }
            });
        }
    });
    assert_eq!(g.source_for_test().1.load(SeqCst), 1);
}

#[test]
fn a_late_answer_that_is_higher_and_not_approved_does_not_raise_the_limit() {
    let s = Service::default();
    s.answers("a", Ok(Some(limit(500, 5))));
    let g = GovernedLimits::new(s.clone(), Duration::ZERO);
    g.governed_deadline("a").unwrap();
    s.answers("a", Ok(Some(limit(900, 2)))); // what was true before the tightening
    while_stuck(&s, &g, "a", || {});
    assert_eq!(g.governed_deadline("a"), Ok(read(Some(500), 5, false)));
    assert!(g.stats().raise_refused >= 1);
}

#[test]
fn a_flood_of_names_cannot_open_more_questions_than_the_limit() {
    let s = Service::default();
    s.answers("known", Ok(Some(limit(500, 2))));
    let g = Arc::new(GovernedLimits::new(s.clone(), Duration::ZERO));
    assert_eq!(g.governed_deadline("known"), Ok(read(Some(500), 2, true)));
    let names: Vec<String> = (0..OPEN_QUESTION_LIMIT).map(|i| format!("n{i}")).collect();
    names.iter().for_each(|n| s.stick(n));
    thread::scope(|t| {
        for n in &names {
            t.spawn(|| g.governed_deadline(n));
        }
        s.wait_until_open(OPEN_QUESTION_LIMIT);
        let ask = |agent: &'static str| {
            let g = g.clone();
            soon(agent, move || g.governed_deadline(agent))
        };
        let (known, new) = (ask("known"), ask("one-more"));
        let (stats, open) = (g.stats(), s.open());
        s.release();
        // No answer: a known limit stands and says it is not confirmed, an unknown one holds the run.
        assert_eq!(known, Ok(read(Some(500), 2, false)));
        assert_eq!(new, Err(UnknownLimit));
        assert_eq!((stats.not_asked, open), (2, OPEN_QUESTION_LIMIT));
    });
    // The places are free again.
    assert_eq!(g.governed_deadline("one-more"), Ok(read(None, 0, true)));
    assert_eq!(g.governed_deadline("known"), Ok(read(Some(500), 2, true)));
}

#[test]
fn an_agent_being_asked_about_keeps_its_place_when_a_flood_of_names_fills_the_memory() {
    let s = Service::default();
    s.answers("slow", Ok(Some(limit(500, 2))));
    s.stick("slow");
    let g = GovernedLimits::new(s.clone(), Duration::from_secs(600));
    thread::scope(|t| {
        let slow = t.spawn(|| g.governed_deadline("slow"));
        s.wait_until_open(1);
        for i in 0..AGENT_CACHE_LIMIT {
            g.governed_deadline(&format!("n{i}")).unwrap(); // the last one makes the reader forget the others
        }
        s.release();
        assert_eq!(slow.join().unwrap(), Ok(read(Some(500), 2, true)));
    });
}

#[test]
fn a_source_that_panics_is_no_answer_and_blocks_nobody() {
    struct Panics;
    impl LimitSource for Panics {
        fn fetch(&self, _: &str) -> Result<Option<Value>, String> {
            panic!("a bug in the source")
        }
    }
    let g = Arc::new(GovernedLimits::new(Panics, Duration::ZERO));
    for _ in 0..2 {
        let h = g.clone();
        assert_eq!(
            soon("the next run", move || h.governed_deadline("a")),
            Err(UnknownLimit)
        );
    }
    assert_eq!(g.stats().source_errors, 2);
}

// ---- one time limit for the whole exchange, over real connections ----

const CUTOFF: Duration = Duration::from_millis(400);

/// Sends a valid reply one byte at a time, a pause before each, so that every single read is quick.
fn trickle(mut c: impl Read + Write) {
    let _ = c.read(&mut [0u8; 2048]);
    let body = limit(500, 2).to_string();
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    for b in reply.bytes() {
        thread::sleep(Duration::from_millis(100));
        if c.write_all(&[b]).is_err() {
            return; // the reader hung up
        }
    }
}

fn is_cut_off(source: impl LimitSource + 'static) {
    let took = soon("the read", move || {
        let t = Instant::now();
        assert!(source.fetch("stack.agent.a.deadline_ns").is_err());
        t.elapsed()
    });
    assert!(
        took >= CUTOFF - Duration::from_millis(50),
        "{took:?}: it did not wait at all"
    );
    assert!(
        took < CUTOFF * 4,
        "{took:?}: the limit started again with each byte"
    );
}

#[test]
fn a_reply_that_trickles_in_over_http_is_cut_off_at_the_one_time_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || trickle(listener.accept().unwrap().0));
    is_cut_off(HttpSource {
        host: "127.0.0.1".into(),
        port,
        token: None,
        timeout: CUTOFF,
    });
}

#[cfg(unix)]
#[test]
fn a_reply_that_trickles_in_over_the_unix_socket_is_cut_off_at_the_one_time_limit() {
    let path = std::env::temp_dir().join(format!("gl-trickle-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    thread::spawn(move || trickle(listener.accept().unwrap().0));
    is_cut_off(stack_p3_2::governed_limits::UnixSource {
        path: path.clone(),
        token: None,
        timeout: CUTOFF,
    });
    let _ = std::fs::remove_file(&path);
}
