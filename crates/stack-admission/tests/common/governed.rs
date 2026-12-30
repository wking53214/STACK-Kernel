//! Shared by the governed-deadline tests: a subject that names its agent, a file
//! that stands in for the governance service, and a kernel that listens to it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use stack_admission::{binding, ExecutionLimits, KernelPolicy};
use stack_governed_deadline::GovernedDeadlineSource;
use stack_p3_2::governed_limits::{FileSource, GovernedLimits};
use stack_receipt::{Attempted, Event, Verdict};
use stack_trident::TridentConfig;

use super::*;

pub const MS: u64 = 1_000_000;
/// What the capability is issued for. Long, so that a kill near it cannot be
/// mistaken for a kill at the governed deadline.
pub const APPROVED: u64 = 3_000 * MS;
pub const FLOOR: u64 = 100 * MS;
/// Kill, reap and scheduling on a loaded machine.
pub const SLACK: u64 = 1_000 * MS;

/// `all_pass` about a subject that names `agent`, with the digests and the root
/// recomputed as CNS would.
pub fn case_for(agent: Option<Value>) -> Value {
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

pub fn named() -> Value {
    case_for(Some(json!("agent-7")))
}

/// The file standing in for the service, and the reader's own saved limits.
pub struct Service {
    pub answers: PathBuf,
    pub saved: PathBuf,
}

impl Service {
    pub fn new(dir: &Path) -> Self {
        Self {
            answers: dir.join("service.json"),
            saved: dir.join("saved-limits.json"),
        }
    }
    pub fn says(&self, reply: Value) {
        std::fs::write(
            &self.answers,
            json!({"stack.agent.agent-7.deadline_ns": reply}).to_string(),
        )
        .unwrap();
    }
    pub fn governs_nothing(&self) {
        std::fs::write(&self.answers, "{}").unwrap();
    }
    pub fn goes_down(&self) {
        std::fs::remove_file(&self.answers).unwrap();
    }
    /// A kernel's reader, new or restarted: it asks on every run.
    pub fn reader(&self) -> Box<GovernedDeadlineSource<FileSource>> {
        let source = FileSource {
            path: self.answers.clone(),
        };
        Box::new(GovernedDeadlineSource(
            GovernedLimits::new(source, Duration::ZERO).with_snapshot(&self.saved),
        ))
    }
}

pub fn limit(ns: u64, version: u64) -> Value {
    json!({"limit": ns, "version": version, "last_raise": null})
}
pub fn raised(ns: u64, version: u64) -> Value {
    json!({"limit": ns, "version": version, "last_raise": {"version": version, "limit": ns,
           "approval_id": "g-1", "approved_by": "alice", "approver_verified": true}})
}

pub fn approved_policy() -> KernelPolicy {
    let mut p = policy();
    p.limits = ExecutionLimits::with_deadline_ns(APPROVED);
    p
}

/// A kernel over `dir` with governed deadlines on.
pub fn governed(dir: &Path, p: KernelPolicy, service: &Service) -> Harness {
    governed_by(Builder::new(dir), p, service)
}

/// As [`governed`], for a builder the test set up itself.
pub fn governed_by(builder: Builder, p: KernelPolicy, service: &Service) -> Harness {
    let mut h = builder.policy(p).start();
    h.admission = h
        .admission
        .with_governed_deadlines(service.reader(), FLOOR)
        .unwrap();
    h
}

pub fn attempts(h: &Harness) -> Vec<Attempted> {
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
