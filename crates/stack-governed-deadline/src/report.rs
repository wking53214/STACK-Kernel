//! The way back: what really happened to governed runs, sent to the governance
//! service (P3-2 deadline contract v1, sections 3 to 5).
//!
//! The kernel's signed receipt log is the only source and the only queue. This
//! side keeps no state at all: it asks the service for the last position it
//! saved, checks that the log still holds that very record, and sends what
//! follows. The service saves before it confirms. So a crash on either side
//! causes a repeat, never a loss, and a repeat is recognised by its position.
//!
//! A report goes out on every call, also when nothing happened: silence must be
//! distinguishable from calm. Runs still open are in it, and a run whose end is
//! long overdue is named as such.
//!
//! Only runs under a governed deadline are reported; the others name no agent.
//! Reading does not take the log's lock, so the kernel is never held up. Each
//! call reads the whole current log file (at most 1 GiB, usually far less).

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use stack_receipt::{
    Event, ExecutionId, ExitObserved, FileReceiptLog, GovernedDeadline, LogError, Outcome,
    ReceiptPublicKey, SignedRecord, Terminal,
};

/// The contract version every batch carries.
pub const CONTRACT: u64 = 1;
/// Ended runs in one batch at most.
pub const MAX_RUNS_PER_BATCH: usize = 500;
/// How long after its deadline a run may stay open before it is overdue: the
/// kill, the reap and the terminal record.
pub const OVERDUE_GRACE_MS: u64 = 15_000;

const MAX_REPLY_BYTES: u64 = 64 * 1024;

/// Why nothing more could be reported. The service then stops hearing from this
/// kernel and says so; nothing is skipped to get going again.
#[derive(Debug)]
pub enum ReportError {
    /// The log or archive could not be read.
    Log(String),
    /// The log does not hold what the service already saved from it.
    Changed(String),
    /// The service could not be reached or did not take the batch.
    Service(String),
}

impl std::fmt::Display for ReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Log(e) => write!(f, "run record: {e}"),
            Self::Changed(e) => write!(f, "run record changed: {e}"),
            Self::Service(e) => write!(f, "service: {e}"),
        }
    }
}

impl std::error::Error for ReportError {}

/// A place in the run record: which log file (1 for the first ever), which
/// record in it, and that record's hash. Position 0 is a file's beginning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Position {
    /// The log file's number; a retired file keeps the number the archive gave it.
    pub segment: u64,
    /// The sequence of the last record covered.
    pub position: u64,
    /// That record's hash in hex, or empty at position 0.
    pub fingerprint: String,
}

impl Position {
    fn start_of(segment: u64) -> Self {
        Self {
            segment,
            position: 0,
            fingerprint: String::new(),
        }
    }
    fn json(&self) -> Value {
        json!({"segment": self.segment, "position": self.position, "fingerprint": self.fingerprint})
    }
    fn parse(v: &Value) -> Option<Self> {
        Some(Self {
            segment: v.get("segment")?.as_u64()?,
            position: v.get("position")?.as_u64()?,
            fingerprint: v.get("fingerprint")?.as_str()?.to_owned(),
        })
    }
}

/// How the service is reached. Same machine only: this crate speaks no TLS.
#[derive(Debug, Clone)]
pub enum Address {
    /// Its Unix socket.
    #[cfg(unix)]
    Unix(PathBuf),
    /// Its port on 127.0.0.1.
    Loopback(u16),
}

/// The governance service.
#[derive(Clone)]
pub struct Service {
    /// Where it listens.
    pub address: Address,
    /// The reporter's own token.
    pub token: Option<String>,
    /// Bound on each read and write.
    pub timeout: Duration,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Service")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

impl Service {
    fn connect(&self) -> std::io::Result<Box<dyn Stream>> {
        let t = Some(self.timeout);
        Ok(match &self.address {
            #[cfg(unix)]
            Address::Unix(path) => {
                let s = std::os::unix::net::UnixStream::connect(path)?;
                s.set_read_timeout(t)?;
                s.set_write_timeout(t)?;
                Box::new(s)
            }
            Address::Loopback(port) => {
                let to = std::net::SocketAddr::from(([127, 0, 0, 1], *port));
                let s = std::net::TcpStream::connect_timeout(&to, self.timeout)?;
                s.set_read_timeout(t)?;
                s.set_write_timeout(t)?;
                Box::new(s)
            }
        })
    }

    fn call(&self, method: &str, path: &str, body: &str) -> Result<Value, ReportError> {
        let fail = |e: String| ReportError::Service(e);
        let auth = match &self.token {
            Some(t) if !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()) => {
                format!("Authorization: Bearer {t}\r\n")
            }
            Some(_) => return Err(fail("the token is empty or not plain text".into())),
            None => String::new(),
        };
        let mut s = self.connect().map_err(|e| fail(e.to_string()))?;
        write!(
            s,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .map_err(|e| fail(e.to_string()))?;
        let mut raw = Vec::new();
        s.take(MAX_REPLY_BYTES)
            .read_to_end(&mut raw)
            .map_err(|e| fail(e.to_string()))?;
        let text = String::from_utf8_lossy(&raw);
        let (head, reply) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| fail("no complete reply".into()))?;
        let status = head.split(' ').nth(1).unwrap_or("none");
        if status != "200" {
            let said: String = reply.chars().take(300).collect();
            return Err(fail(format!("answered {status}: {said}")));
        }
        serde_json::from_str(reply).map_err(|e| fail(e.to_string()))
    }

    fn saved_position(&self, kernel_id: &str) -> Result<Position, ReportError> {
        let mut id = String::new();
        for b in kernel_id.bytes() {
            let _ = write!(id, "%{b:02x}");
        }
        let v = self.call("GET", &format!("/deadline-events?kernel_id={id}"), "")?;
        Position::parse(&v).ok_or_else(|| ReportError::Service("gave no position".into()))
    }

    fn send(&self, batch: &Value) -> Result<Position, ReportError> {
        let v = self.call("POST", "/deadline-events", &batch.to_string())?;
        v.get("saved")
            .and_then(Position::parse)
            .ok_or_else(|| ReportError::Service("did not confirm".into()))
    }
}

/// Every way a governed run can end, in the contract's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Finished,
    Failed,
    Cancelled,
    Killed,
    Late,
    Unconfirmed,
    Unknown,
}

const ENDS: [(End, &str); 7] = [
    (End::Finished, "finished"),
    (End::Failed, "failed"),
    (End::Cancelled, "cancelled"),
    (End::Killed, "killed"),
    (End::Late, "late"),
    (End::Unconfirmed, "unconfirmed"),
    (End::Unknown, "unknown"),
];

impl End {
    fn as_str(self) -> &'static str {
        ENDS.iter()
            .find(|(e, _)| *e == self)
            .map_or("unknown", |(_, s)| s)
    }
    fn passed_its_deadline(self) -> bool {
        matches!(self, Self::Killed | Self::Late | Self::Unconfirmed)
    }
}

/// How the run ended, from what the supervisor saw. A deadline kill needs all
/// three: the deadline passed, the supervisor's own kill, and the process dead.
fn end_of(t: &Terminal, exit: Option<ExitObserved>, applied_ns: u64) -> End {
    let passed = t.elapsed_ns >= applied_ns;
    match (&t.outcome, exit) {
        (Outcome::Completed { .. }, _) => End::Finished,
        (Outcome::TimedOut, Some(ExitObserved::KilledBySupervisor { .. })) if passed => End::Killed,
        (Outcome::TimedOut, Some(ExitObserved::Exited { .. } | ExitObserved::Signaled { .. }))
            if passed =>
        {
            End::Late
        }
        (Outcome::TerminationUnconfirmed { .. }, _) if passed => End::Unconfirmed,
        (Outcome::Terminated { .. } | Outcome::Interrupted { .. }, _) => End::Cancelled,
        (
            Outcome::Crashed { .. }
            | Outcome::SeccompViolation { .. }
            | Outcome::ResourceLimit { .. }
            | Outcome::ResultMissing { .. }
            | Outcome::ExitedNonZero { .. }
            | Outcome::ResultOversized,
            _,
        ) => End::Failed,
        (
            Outcome::TimedOut | Outcome::TerminationUnconfirmed { .. } | Outcome::Unknown { .. },
            _,
        ) => End::Unknown,
    }
}

struct Run<'a> {
    governed: &'a GovernedDeadline,
    permit: String,
    applied_ns: u64,
    started_at_ms: u64,
    attempted_at: u64,
    end: Option<(End, &'a SignedRecord, u64)>, // how, the record that says so, elapsed
}

/// Every governed run in a log file, by the order it was attempted.
fn runs(records: &[SignedRecord]) -> Vec<Run<'_>> {
    let mut permits: HashMap<ExecutionId, String> = HashMap::new();
    let mut at: HashMap<ExecutionId, usize> = HashMap::new();
    let mut out: Vec<Run<'_>> = Vec::new();
    for signed in records {
        let r = signed.record();
        match &r.event {
            Event::Authorized(a) => {
                permits.insert(r.execution_id, a.capability.cap_digest.to_hex());
            }
            Event::Attempted(a) => {
                if let (Some(governed), Some(w)) = (&a.governed, &a.worker) {
                    at.insert(r.execution_id, out.len());
                    out.push(Run {
                        governed,
                        permit: permits.remove(&r.execution_id).unwrap_or_default(),
                        applied_ns: w.limits.wall_clock_deadline_ns,
                        started_at_ms: a.started_at_ms,
                        attempted_at: r.sequence,
                        end: None,
                    });
                }
            }
            Event::Terminal(_) | Event::TerminalObserved(_) | Event::Recovered(_) => {
                permits.remove(&r.execution_id);
                if let Some(run) = at.remove(&r.execution_id).and_then(|i| out.get_mut(i)) {
                    let (end, elapsed) = match r.event.terminal_parts() {
                        Some((t, seen)) => (
                            end_of(t, seen.map(|o| o.exit), run.applied_ns),
                            t.elapsed_ns,
                        ),
                        None => (End::Unknown, 0), // found open by a restart: nobody knows
                    };
                    run.end = Some((end, signed, elapsed));
                }
            }
            Event::Proposed(_) | Event::Rejected(_) => {}
        }
    }
    out
}

#[derive(Default)]
struct Row {
    ends: Vec<End>,
    finished_ns: Vec<u64>,
    open: u64,
    overdue: u64,
}

impl Row {
    fn json(mut self, agent_id: &str) -> Value {
        let mut v = json!({"agent_id": agent_id, "open": self.open, "overdue": self.overdue,
                           "last_end": self.ends.last().map(|e| e.as_str())});
        for (end, name) in ENDS {
            v[name] = json!(self.ends.iter().filter(|e| **e == end).count());
        }
        self.finished_ns.sort_unstable();
        v["finished_median_ns"] = json!(self.finished_ns.get(self.finished_ns.len() / 2));
        v
    }
}

/// What one call did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Progress {
    /// What the service has now saved.
    pub saved: Position,
    /// Governed runs whose end was in this batch.
    pub runs: usize,
    /// Whether there is more to send at once.
    pub more: bool,
}

/// Reports one kernel's governed runs.
#[derive(Debug)]
pub struct Reporter {
    /// The kernel's live receipt log.
    pub log: PathBuf,
    /// Where full logs are retired to (`stack-receipt-archive`), if anywhere.
    pub archive: Option<PathBuf>,
    /// The kernel whose log it must be.
    pub kernel_id: String,
    /// The kernel's receipt public keys. A record no key signed is not reported.
    pub keys: Vec<ReceiptPublicKey>,
    /// Where to send.
    pub service: Service,
    /// Ended runs in one batch at most: 1 to [`MAX_RUNS_PER_BATCH`].
    pub max_runs: usize,
}

impl Reporter {
    fn archived(&self, segment: u64) -> Option<PathBuf> {
        let dir = self.archive.as_deref()?;
        // The note is written last: with it, the file is complete.
        let note = dir.join(format!("segment-{segment:06}.note"));
        note.is_file()
            .then(|| dir.join(format!("segment-{segment:06}.log")))
    }

    fn read(path: &Path) -> Result<Vec<SignedRecord>, ReportError> {
        FileReceiptLog::read_file(path)
            .map(|p| p.records)
            .map_err(|e: LogError| ReportError::Log(e.to_string()))
    }

    /// Sends what follows the last saved position, at most one batch, and
    /// returns once the service has it on disk. `now_ms` is the wall clock.
    pub fn report(&self, now_ms: u64) -> Result<Progress, ReportError> {
        let from = self.service.saved_position(&self.kernel_id)?;
        let retired = self.archived(from.segment);
        let is_retired = retired.is_some();
        if !is_retired && from.segment > 1 && self.archived(from.segment - 1).is_none() {
            return Err(ReportError::Log(format!(
                "log file {} cannot be the live one: file {} is not in the archive",
                from.segment,
                from.segment - 1
            )));
        }
        let records = Self::read(retired.as_deref().unwrap_or(&self.log))?;
        // A retired file never comes back; if one appeared while reading, read again next time.
        if !is_retired && self.archived(from.segment).is_some() {
            return Err(ReportError::Log(
                "the log was retired while it was read".into(),
            ));
        }
        self.check(&records, &from)?;

        let head = records.last().map_or(0, |r| r.record().sequence);
        let all = runs(&records);
        let mut ended: Vec<&Run<'_>> = all
            .iter()
            .filter(|r| ended_at(r).is_some_and(|n| n > from.position))
            .collect();
        ended.sort_by_key(|r| ended_at(r));
        let max_runs = self.max_runs.clamp(1, MAX_RUNS_PER_BATCH);
        let more = ended.len() > max_runs;
        ended.truncate(max_runs);
        let to = if more {
            ended.last().and_then(|r| ended_at(r)).unwrap_or(head)
        } else {
            head
        };
        // The end of a retired file is reached: the next batch starts the next one. A run
        // that file leaves open can never be closed in it, so its end is unknown for good.
        if is_retired && from.position == head {
            let mut rows: BTreeMap<&str, Row> = BTreeMap::new();
            for r in all.iter().filter(|r| r.end.is_none()) {
                let row = rows.entry(&r.governed.agent_id).or_default();
                row.ends.push(End::Unknown);
            }
            let n = rows.values().map(|r| r.ends.len()).sum();
            let next = Position::start_of(from.segment + 1);
            return self.send(&from, &next, Vec::new(), rows, n, true);
        }
        let to_position = if to == from.position {
            from.clone()
        } else {
            Position {
                segment: from.segment,
                position: to,
                fingerprint: at(&records, to).map(hex_of).unwrap_or_default(),
            }
        };
        let mut rows: BTreeMap<&str, Row> = BTreeMap::new();
        let mut events = Vec::new();
        for run in &ended {
            let Some((end, record, elapsed)) = run.end else {
                continue;
            };
            let row = rows.entry(&run.governed.agent_id).or_default();
            row.ends.push(end);
            if end == End::Finished {
                row.finished_ns.push(elapsed);
            }
            if end.passed_its_deadline() {
                events.push(event(run, end, record, elapsed));
            }
        }
        for run in all
            .iter()
            .filter(|r| r.attempted_at <= to && ended_at(r).is_none_or(|n| n > to))
        {
            let row = rows.entry(&run.governed.agent_id).or_default();
            row.open += 1;
            let due = run.started_at_ms + run.applied_ns / 1_000_000 + OVERDUE_GRACE_MS;
            if run.end.is_none() && now_ms > due {
                row.overdue += 1;
            }
        }
        self.send(
            &from,
            &to_position,
            events,
            rows,
            ended.len(),
            more || is_retired,
        )
    }

    /// The log is this kernel's, still holds what was saved from it, and every
    /// record about to be reported is signed by a key this side was given.
    fn check(&self, records: &[SignedRecord], from: &Position) -> Result<(), ReportError> {
        if let Some(r) = records
            .iter()
            .find(|r| r.record().kernel_id != self.kernel_id)
        {
            return Err(ReportError::Log(format!(
                "it belongs to kernel {:?}",
                r.record().kernel_id
            )));
        }
        if from.position > 0
            && at(records, from.position).map(hex_of).as_ref() != Some(&from.fingerprint)
        {
            return Err(ReportError::Changed(format!(
                "record {} of file {} is not the one that was saved",
                from.position, from.segment
            )));
        }
        let new = records
            .iter()
            .filter(|r| r.record().sequence > from.position);
        for r in new {
            if !self.keys.iter().any(|k| r.verify(k).is_ok()) {
                return Err(ReportError::Log(format!(
                    "record {} is not signed by a known key",
                    r.record().sequence
                )));
            }
        }
        Ok(())
    }

    fn send(
        &self,
        from: &Position,
        to: &Position,
        events: Vec<Value>,
        rows: BTreeMap<&str, Row>,
        runs: usize,
        more: bool,
    ) -> Result<Progress, ReportError> {
        let agents: Vec<Value> = rows.into_iter().map(|(id, r)| r.json(id)).collect();
        let saved = self.service.send(&json!({
            "contract": CONTRACT, "kernel_id": self.kernel_id, "origin": "supervisor",
            "from": from.json(), "to": to.json(), "events": events, "agents": agents,
        }))?;
        if saved != *to {
            return Err(ReportError::Service("confirmed another position".into()));
        }
        Ok(Progress { saved, runs, more })
    }
}

fn at(records: &[SignedRecord], sequence: u64) -> Option<&SignedRecord> {
    let i = usize::try_from(sequence.checked_sub(1)?).ok()?;
    records.get(i).filter(|r| r.record().sequence == sequence)
}

fn hex_of(r: &SignedRecord) -> String {
    r.hash().iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn ended_at(r: &Run<'_>) -> Option<u64> {
    r.end.map(|(_, record, _)| record.record().sequence)
}

fn event(run: &Run<'_>, end: End, record: &SignedRecord, elapsed_ns: u64) -> Value {
    let g = run.governed;
    json!({
        "event_id": record.record().execution_id.to_hex(),
        "position": record.record().sequence, "fingerprint": hex_of(record),
        "agent_id": g.agent_id, "permit": run.permit,
        "approved_ns": g.approved_ns, "governed_ns": g.governed_ns,
        "governed_version": g.governed_version, "confirmed": g.confirmed,
        "applied_ns": run.applied_ns, "elapsed_ns": elapsed_ns, "outcome": end.as_str(),
        "origin": "supervisor", "recorded_at_ms": record.record().recorded_at_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_confirmed_kill_after_the_deadline_is_a_deadline_kill() {
        let killed = Some(ExitObserved::KilledBySupervisor { signal: 9 });
        let why = || "x".to_owned();
        let unsure = || Outcome::TerminationUnconfirmed { reason: why() };
        for (outcome, exit, elapsed, want) in [
            (Outcome::TimedOut, killed, 100, End::Killed),
            (
                Outcome::TimedOut,
                Some(ExitObserved::Exited { code: 0 }),
                100,
                End::Late,
            ),
            (
                Outcome::TimedOut,
                Some(ExitObserved::Signaled { signal: 11 }),
                100,
                End::Late,
            ),
            // Contradictions and gaps in what was seen are unknown, never a kill.
            (Outcome::TimedOut, killed, 99, End::Unknown),
            (Outcome::TimedOut, None, 100, End::Unknown),
            (
                Outcome::TimedOut,
                Some(ExitObserved::Unreaped),
                100,
                End::Unknown,
            ),
            (
                Outcome::TimedOut,
                Some(ExitObserved::NotObserved),
                100,
                End::Unknown,
            ),
            (
                unsure(),
                Some(ExitObserved::Unreaped),
                100,
                End::Unconfirmed,
            ),
            (unsure(), Some(ExitObserved::Unreaped), 99, End::Unknown),
            (
                Outcome::Terminated { signal: 9 },
                killed,
                100,
                End::Cancelled,
            ),
            (
                Outcome::Interrupted { reason: why() },
                None,
                0,
                End::Cancelled,
            ),
            (
                Outcome::Crashed { signal: 9 },
                Some(ExitObserved::Signaled { signal: 9 }),
                100,
                End::Failed,
            ),
            (
                Outcome::ExitedNonZero { exit_code: 1 },
                Some(ExitObserved::Exited { code: 1 }),
                1,
                End::Failed,
            ),
            (
                Outcome::Unknown { reason: why() },
                killed,
                100,
                End::Unknown,
            ),
        ] {
            let t = Terminal {
                outcome,
                completed_at_ms: 0,
                elapsed_ns: elapsed,
            };
            assert_eq!(end_of(&t, exit, 100), want, "{t:?} {exit:?}");
        }
    }
}
