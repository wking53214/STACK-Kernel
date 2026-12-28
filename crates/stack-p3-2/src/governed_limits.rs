// Governed limits: read the per-agent limits that the governance service may tighten.
//
// The governance service (wking53214/experimental, scripts/adjudication_server.py) keeps one
// boundary per agent and limit, named `stack.agent.<agent>.<suffix>`. It may lower a limit on
// its own; only a named human may raise one. This client reads the current value before the
// kernel starts work for an agent.
//
// Safety rules (all tested):
// - The configured default is a CEILING. A governed value above it is ignored.
//   A broken or hostile service therefore cannot loosen the kernel past its own config.
// - If the service is unreachable, slow, or returns anything that is not a positive whole
//   number, the kernel keeps the last good value (or the default if it has none). It never
//   fails open to "unlimited" and never stops running because the service is down.
// - Reads are cached for `ttl`, so the hot path does not wait on the network.
//
// Transport: `UnixSource` (the service's Unix socket, same machine, nothing on a network) is the one to
// use. `HttpSource` is plain HTTP and will not send a token anywhere but loopback. This crate speaks no
// TLS; for a service on another machine see GOVERNED_LIMITS.md, "Transport".

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// Which limit of an agent is being read. The suffix must match the governance side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LimitKind {
    DeadlineNs,
    TokensCapacity,
    MemoryCapacityBytes,
}

impl LimitKind {
    pub fn suffix(&self) -> &'static str {
        match self {
            LimitKind::DeadlineNs => "deadline_ns",
            LimitKind::TokensCapacity => "tokens_capacity",
            LimitKind::MemoryCapacityBytes => "memory_capacity_bytes",
        }
    }
}

/// The governance side keeps ids that match `^[A-Za-z0-9._-]{1,64}$` as they are and replaces
/// every other id with `h-` + the first 24 hex characters of its SHA-256.
pub fn agent_key(agent_id: &str) -> String {
    safe_key(agent_id)
}

/// The class part of a boundary id uses the same rule as an agent id, so the Python side needs no second rule.
pub fn class_key(tool_class: &str) -> String {
    safe_key(tool_class)
}

fn safe_key(raw: &str) -> String {
    // "h-" is reserved for hashed keys (red team finding S4 on the Python side): an id that already looks like
    // a hashed key is hashed again, so it cannot land on another identity's boundary.
    let safe = !raw.is_empty()
        && raw.len() <= 64
        && !raw.starts_with("h-")
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
    if safe {
        raw.to_string()
    } else {
        let digest = hex::encode(Sha256::digest(raw.as_bytes()));
        format!("h-{}", &digest[..24])
    }
}

pub fn boundary_id(agent_id: &str, kind: LimitKind) -> String {
    format!("stack.agent.{}.{}", agent_key(agent_id), kind.suffix())
}

/// Per-class deadline boundary: `stack.agent.<agent>.class.<class>.deadline_ns`. Only the deadline has class limits.
pub fn class_boundary_id(agent_id: &str, tool_class: &str) -> String {
    format!(
        "stack.agent.{}.class.{}.{}",
        agent_key(agent_id),
        class_key(tool_class),
        LimitKind::DeadlineNs.suffix()
    )
}

/// The kernel's own lowest acceptable class deadline, as a share of its configured default. A governed class
/// deadline below this is raised to it, whatever the service says (answers a service that is faulty or hostile).
pub const CLASS_DEADLINE_FLOOR: f64 = 0.25;
/// Class boundaries kept in the cache at most; further new class ids are not fetched (default applies).
pub const CLASS_CACHE_LIMIT: usize = 4096;

/// Where limits come from. `Ok(None)` means "no such boundary yet" (nothing has been tightened).
pub trait LimitSource: Send + Sync {
    fn fetch(&self, boundary_id: &str) -> Result<Option<serde_json::Value>, String>;
}

/// Reads a JSON file shaped `{"<boundary id>": <limit>}`. Useful where the service writes a
/// snapshot and the kernel has no network path to it.
pub struct FileSource {
    pub path: std::path::PathBuf,
}

impl LimitSource for FileSource {
    fn fetch(&self, boundary_id: &str) -> Result<Option<serde_json::Value>, String> {
        let text = std::fs::read_to_string(&self.path).map_err(|e| e.to_string())?;
        let doc: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        Ok(doc.get(boundary_id).cloned())
    }
}

/// `GET /boundaries/<id>` against the adjudication server over plain HTTP, bearer token optional. With a
/// token set, an address that is not loopback is refused (counted in `source_errors`): the token and the
/// limits would cross the network readable and changeable by anyone on the path (threat T10).
pub struct HttpSource {
    pub host: String,
    pub port: u16,
    pub token: Option<String>,
    pub timeout: Duration,
}

const MAX_RESPONSE_BYTES: u64 = 64 * 1024;

impl LimitSource for HttpSource {
    fn fetch(&self, boundary_id: &str) -> Result<Option<serde_json::Value>, String> {
        let req = request(boundary_id, &self.host, self.token.as_deref())?;
        let addr = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| e.to_string())?
            .next()
            .ok_or("no address")?;
        if self.token.is_some() && !addr.ip().is_loopback() {
            return Err(
                "refusing to send a token over plain HTTP to an address that is not loopback"
                    .into(),
            );
        }
        let stream = TcpStream::connect_timeout(&addr, self.timeout).map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| e.to_string())?;
        exchange(stream, &req)
    }
}

/// `GET /boundaries/<id>` over the server's Unix socket (`ADJUDICATION_UNIX_SOCKET`). Nothing crosses a
/// network, and the socket file's owner and mode decide who may connect. Whoever can create a file at
/// `path` can pose as the service, so keep it in a directory only the service's user can write to.
#[cfg(unix)]
pub struct UnixSource {
    pub path: std::path::PathBuf,
    pub token: Option<String>,
    pub timeout: Duration,
}

#[cfg(unix)]
impl LimitSource for UnixSource {
    fn fetch(&self, boundary_id: &str) -> Result<Option<serde_json::Value>, String> {
        use socket2::{Domain, SockAddr, Socket, Type};
        let req = request(boundary_id, "localhost", self.token.as_deref())?;
        // std's UnixStream::connect has no timeout, and connecting to a hung server whose queue is full
        // blocks for ever (with the limits lock held). On Linux a send timeout set first bounds it.
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None).map_err(|e| e.to_string())?;
        socket
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| e.to_string())?;
        socket
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| e.to_string())?;
        let addr = SockAddr::unix(&self.path).map_err(|e| e.to_string())?;
        socket.connect(&addr).map_err(|e| e.to_string())?;
        exchange(socket, &req)
    }
}

fn request(boundary_id: &str, host: &str, token: Option<&str>) -> Result<String, String> {
    // The id is built from a sanitized agent key, but refuse anything that could alter
    // the request line regardless of where the caller got it.
    if !boundary_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        return Err("unsafe boundary id".into());
    }
    let auth = match token {
        Some(t) if t.bytes().all(|b| b.is_ascii_graphic()) => {
            format!("Authorization: Bearer {}\r\n", t)
        }
        Some(_) => return Err("unsafe token".into()),
        None => String::new(),
    };
    Ok(format!(
        "GET /boundaries/{} HTTP/1.1\r\nHost: {}\r\n{}Connection: close\r\n\r\n",
        boundary_id, host, auth
    ))
}

fn exchange(mut stream: impl Read + Write, req: &str) -> Result<Option<serde_json::Value>, String> {
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    stream
        .take(MAX_RESPONSE_BYTES)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n").ok_or("malformed response")?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("malformed status line")?;
    match status {
        200 => {
            let doc: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
            Ok(doc.get("limit").cloned())
        }
        404 => Ok(None),
        other => Err(format!("http status {}", other)),
    }
}

/// Counters, so an operator can see when the service is failing or returning junk.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LimitStats {
    pub fetched: u64,
    pub source_errors: u64,
    pub invalid_values: u64,
    pub above_ceiling: u64,
    pub below_floor: u64,
    pub class_cache_full: u64,
    pub snapshot_restored: u64,
    pub snapshot_rejected: u64,
    pub snapshot_write_errors: u64,
}

struct Entry {
    value: Option<u64>, // last good governed value
    checked: Instant,
    restored: bool, // loaded from the snapshot and not yet confirmed by the service
}

pub struct GovernedLimits<S: LimitSource> {
    source: S,
    ttl: Duration,
    state: Mutex<(HashMap<String, Entry>, LimitStats)>,
    deadline_floor: Option<f64>,
    snapshot: Option<std::path::PathBuf>,
}

/// A governed value is usable only if it is a positive finite number. A fractional value is rounded
/// DOWN: the governance side tightens by a factor (0.9 of 512 MiB is 483,183,820.8 bytes), and the
/// first trace replays showed the kernel ignoring every tightened memory cap because this function
/// refused the fraction. Flooring can only make a limit stricter, never looser, so it keeps the
/// ceiling rule intact. Values that floor to zero are still refused.
fn parse_limit(v: &serde_json::Value) -> Option<u64> {
    if let Some(u) = v.as_u64() {
        return if u > 0 { Some(u) } else { None };
    }
    let f = v.as_f64()?;
    if f.is_finite() && (1.0..1.8446744073709552e19).contains(&f) {
        Some(f.floor() as u64)
    } else {
        None
    }
}

impl<S: LimitSource> GovernedLimits<S> {
    pub fn new(source: S, ttl: Duration) -> Self {
        Self {
            source,
            ttl,
            state: Mutex::new((HashMap::new(), LimitStats::default())),
            deadline_floor: None,
            snapshot: None,
        }
    }

    pub fn stats(&self) -> LimitStats {
        self.state.lock().map(|g| g.1.clone()).unwrap_or_default()
    }

    /// Opt in to a kernel-side floor on the whole-agent deadline: a governed deadline below `ratio` x default is raised
    /// to it. Off unless called, so existing behavior is unchanged. A ratio outside (0, 1] is ignored.
    pub fn with_deadline_floor(mut self, ratio: f64) -> Self {
        if ratio.is_finite() && ratio > 0.0 && ratio <= 1.0 {
            self.deadline_floor = Some(ratio);
        }
        self
    }

    /// Keep the last good governed values in a file so a restart does not forget them (limit F3 of the Round 23 proposal).
    /// On start the file is read and every value goes through the same checks as a live one (positive, at most the
    /// default, at least the floor), so a damaged or edited file can only produce a limit between the floor and the default.
    /// Restored values are treated as stale: the first lookup asks the service, a larger answer replaces them, and a
    /// "nothing governed" answer clears them. Only when the service cannot be reached does a restored value stand.
    /// A bad or missing file is ignored (default applies) and counted. Written only when a value changes.
    pub fn with_snapshot(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        let path = path.into();
        let now = Instant::now();
        let stale = now
            .checked_sub(self.ttl + Duration::from_secs(1))
            .unwrap_or(now);
        if let Ok(text) = std::fs::read_to_string(&path) {
            let (map, stats) = &mut *self.state.lock().unwrap();
            match serde_json::from_str::<HashMap<String, serde_json::Value>>(&text) {
                Ok(items) => {
                    for (id, v) in items.into_iter().take(CLASS_CACHE_LIMIT + 64) {
                        let id_ok = !id.is_empty()
                            && id.len() <= 256
                            && id.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-'
                            });
                        match (id_ok, parse_limit(&v)) {
                            (true, Some(n)) => {
                                map.insert(
                                    id,
                                    Entry {
                                        value: Some(n),
                                        checked: stale,
                                        restored: true,
                                    },
                                );
                                stats.snapshot_restored += 1;
                            }
                            _ => stats.snapshot_rejected += 1,
                        }
                    }
                }
                Err(_) => stats.snapshot_rejected += 1,
            }
        }
        self.snapshot = Some(path);
        self
    }

    fn write_snapshot(&self, map: &HashMap<String, Entry>, stats: &mut LimitStats) {
        let Some(path) = &self.snapshot else { return };
        let items: HashMap<&String, u64> = map
            .iter()
            .filter_map(|(k, e)| e.value.map(|v| (k, v)))
            .collect();
        let tmp = path.with_extension("tmp");
        let ok = serde_json::to_vec(&items).ok().is_some_and(|b| {
            std::fs::write(&tmp, b).is_ok() && std::fs::rename(&tmp, path).is_ok()
        });
        if !ok {
            stats.snapshot_write_errors += 1;
        }
    }

    #[doc(hidden)]
    pub fn source_for_test(&self) -> &S {
        &self.source
    }

    fn floor_of(ratio: f64, default: u64) -> u64 {
        (((default as f64) * ratio).ceil() as u64).clamp(1, default.max(1))
    }

    /// The limit to enforce for this agent right now: never above `default`.
    pub fn effective(&self, agent_id: &str, kind: LimitKind, default: u64) -> u64 {
        let floor = match (kind, self.deadline_floor) {
            (LimitKind::DeadlineNs, Some(r)) => Some(Self::floor_of(r, default)),
            _ => None,
        };
        self.lookup(&boundary_id(agent_id, kind), default, floor, false)
    }

    /// Deadline for one tool class of an agent: the lowest of the class limit, the agent limit and `default`. The
    /// class limit is always held to [CLASS_DEADLINE_FLOOR x default, default] by the kernel itself. No class, an empty
    /// class, a missing class limit or an unusable class limit leaves exactly the whole-agent result.
    pub fn effective_for_class(
        &self,
        agent_id: &str,
        tool_class: Option<&str>,
        default: u64,
    ) -> u64 {
        let agent_value = self.effective(agent_id, LimitKind::DeadlineNs, default);
        let class = match tool_class {
            Some(c) if !c.is_empty() => c,
            _ => return agent_value,
        };
        let floor = Self::floor_of(CLASS_DEADLINE_FLOOR, default);
        let class_value = self.lookup(
            &class_boundary_id(agent_id, class),
            default,
            Some(floor),
            true,
        );
        class_value.min(agent_value)
    }

    fn lookup(&self, id: &str, default: u64, floor: Option<u64>, is_class: bool) -> u64 {
        let id = id.to_string();
        let now = Instant::now();
        // A poisoned lock means another thread panicked; stay on the safe default.
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => return default,
        };
        if is_class && !guard.0.contains_key(&id) && guard.0.len() >= CLASS_CACHE_LIMIT {
            guard.1.class_cache_full += 1;
            return default;
        }
        let fresh = guard
            .0
            .get(&id)
            .is_some_and(|e| now.duration_since(e.checked) < self.ttl);
        if !fresh {
            // Network I/O happens under the lock, bounded by the source timeout. A kernel that
            // cannot afford that should call this from a refresher thread and read the cache.
            let result = self.source.fetch(&id);
            let (map, stats) = &mut *guard;
            let entry = map.entry(id.clone()).or_insert(Entry {
                value: None,
                checked: now,
                restored: false,
            });
            entry.checked = now; // also on failure: do not hammer a down service
            let before = entry.value;
            match result {
                Err(_) => stats.source_errors += 1,
                Ok(None) => {
                    stats.fetched += 1;
                    if entry.restored {
                        entry.value = None; // the service answered: nothing is governed, a stale snapshot must not outlive that
                        entry.restored = false;
                    }
                }
                Ok(Some(v)) => match parse_limit(&v) {
                    Some(n) => {
                        stats.fetched += 1;
                        entry.value = Some(n);
                        entry.restored = false;
                    }
                    None => stats.invalid_values += 1,
                },
            }
            if entry.value != before {
                self.write_snapshot(&*map, stats);
            }
        }
        let (map, stats) = &mut *guard;
        match map.get(&id).and_then(|e| e.value) {
            Some(v) if v > default => {
                stats.above_ceiling += 1;
                default
            }
            Some(v) => match floor {
                Some(f) if v < f => {
                    stats.below_floor += 1;
                    f
                }
                _ => v,
            },
            None => default,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex as StdMutex};
    use std::thread;

    struct Scripted {
        replies: StdMutex<Vec<Result<Option<serde_json::Value>, String>>>,
        calls: StdMutex<u32>,
    }
    impl Scripted {
        fn new(r: Vec<Result<Option<serde_json::Value>, String>>) -> Arc<Self> {
            Arc::new(Self {
                replies: StdMutex::new(r),
                calls: StdMutex::new(0),
            })
        }
    }
    impl LimitSource for Arc<Scripted> {
        fn fetch(&self, _id: &str) -> Result<Option<serde_json::Value>, String> {
            *self.calls.lock().unwrap() += 1;
            let mut r = self.replies.lock().unwrap();
            if r.is_empty() {
                Ok(None)
            } else {
                r.remove(0)
            }
        }
    }

    fn j(s: &str) -> serde_json::Value {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn ids_match_the_governance_side() {
        assert_eq!(
            boundary_id("agent-1", LimitKind::TokensCapacity),
            "stack.agent.agent-1.tokens_capacity"
        );
        // Reference value computed with Python: hashlib.sha256(b"a b").hexdigest()[:24]
        assert_eq!(
            agent_key("a b"),
            format!("h-{}", &hex::encode(Sha256::digest(b"a b"))[..24])
        );
        assert!(agent_key("a/b").starts_with("h-"));
        assert!(agent_key("").starts_with("h-"));
        assert!(agent_key(&"x".repeat(65)).starts_with("h-"));
        assert_eq!(agent_key(&"x".repeat(64)), "x".repeat(64));
    }

    #[test]
    fn uses_default_when_nothing_governed() {
        let g = GovernedLimits::new(Scripted::new(vec![Ok(None)]), Duration::from_secs(60));
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 1000);
    }

    #[test]
    fn applies_a_tightened_limit() {
        let g = GovernedLimits::new(
            Scripted::new(vec![Ok(Some(j("729")))]),
            Duration::from_secs(60),
        );
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 729);
    }

    #[test]
    fn accepts_whole_floats_the_service_may_send() {
        let g = GovernedLimits::new(
            Scripted::new(vec![Ok(Some(j("729.0")))]),
            Duration::from_secs(60),
        );
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 729);
    }

    #[test]
    fn a_value_above_the_ceiling_is_ignored() {
        let g = GovernedLimits::new(
            Scripted::new(vec![Ok(Some(j("5000")))]),
            Duration::from_secs(60),
        );
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 1000);
        assert_eq!(g.stats().above_ceiling, 1);
    }

    #[test]
    fn a_fractional_value_is_floored_never_raised() {
        let g = GovernedLimits::new(
            Scripted::new(vec![Ok(Some(j("483183820.8")))]),
            Duration::from_secs(60),
        );
        assert_eq!(
            g.effective("a", LimitKind::MemoryCapacityBytes, 536870912),
            483183820
        );
        let g = GovernedLimits::new(
            Scripted::new(vec![Ok(Some(j("0.9")))]),
            Duration::from_secs(60),
        );
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 1000); // floors to zero: refused
        assert_eq!(g.stats().invalid_values, 1);
    }

    #[test]
    fn junk_values_never_loosen_and_keep_the_last_good_value() {
        for bad in ["0", "-5", "0.5", "\"900\"", "null", "true", "[900]"] {
            let g = GovernedLimits::new(
                Scripted::new(vec![Ok(Some(j("700"))), Ok(Some(j(bad)))]),
                Duration::ZERO,
            );
            assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 700);
            assert_eq!(
                g.effective("a", LimitKind::TokensCapacity, 1000),
                700,
                "bad value {bad}"
            );
            assert_eq!(g.stats().invalid_values, 1, "bad value {bad}");
        }
    }

    #[test]
    fn source_failure_keeps_last_good_or_default() {
        let g = GovernedLimits::new(Scripted::new(vec![Err("down".into())]), Duration::ZERO);
        assert_eq!(g.effective("a", LimitKind::DeadlineNs, 1000), 1000);
        let g = GovernedLimits::new(
            Scripted::new(vec![Ok(Some(j("800"))), Err("down".into())]),
            Duration::ZERO,
        );
        assert_eq!(g.effective("a", LimitKind::DeadlineNs, 1000), 800);
        assert_eq!(g.effective("a", LimitKind::DeadlineNs, 1000), 800);
        assert_eq!(g.stats().source_errors, 1);
    }

    #[test]
    fn a_later_larger_value_below_the_ceiling_is_accepted() {
        // The service only raises a limit after a named operator approves it, so the client
        // follows it up to the configured ceiling.
        let g = GovernedLimits::new(
            Scripted::new(vec![Ok(Some(j("500"))), Ok(Some(j("900")))]),
            Duration::ZERO,
        );
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 500);
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 900);
    }

    #[test]
    fn caches_within_ttl() {
        let s = Scripted::new(vec![Ok(Some(j("500")))]);
        let g = GovernedLimits::new(s.clone(), Duration::from_secs(60));
        for _ in 0..5 {
            assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 500);
        }
        assert_eq!(*s.calls.lock().unwrap(), 1);
    }

    #[test]
    fn limits_are_per_agent_and_per_kind() {
        let s = Scripted::new(vec![Ok(Some(j("500"))), Ok(None), Ok(None)]);
        let g = GovernedLimits::new(s, Duration::from_secs(60));
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 500);
        assert_eq!(g.effective("b", LimitKind::TokensCapacity, 1000), 1000);
        assert_eq!(g.effective("a", LimitKind::DeadlineNs, 2000), 2000);
    }

    #[test]
    fn file_source_reads_a_snapshot() {
        let dir = std::env::temp_dir().join(format!("gl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("limits.json");
        std::fs::write(&p, r#"{"stack.agent.a.tokens_capacity": 640}"#).unwrap();
        let g = GovernedLimits::new(FileSource { path: p.clone() }, Duration::ZERO);
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 640);
        std::fs::write(&p, "not json").unwrap();
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 640); // keeps last good
        assert_eq!(g.stats().source_errors, 1);
        let missing = GovernedLimits::new(
            FileSource {
                path: dir.join("nope.json"),
            },
            Duration::ZERO,
        );
        assert_eq!(
            missing.effective("a", LimitKind::TokensCapacity, 1000),
            1000
        );
    }

    /// A one-shot fake server returning `response`; yields the request it saw.
    fn serve_once(response: String) -> (u16, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap();
            s.write_all(response.as_bytes()).unwrap();
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        (port, h)
    }

    fn http(port: u16, token: Option<&str>) -> HttpSource {
        HttpSource {
            host: "127.0.0.1".into(),
            port,
            token: token.map(String::from),
            timeout: Duration::from_secs(2),
        }
    }

    fn ok_body(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        )
    }

    #[test]
    fn http_source_reads_limit_and_sends_token() {
        let (port, h) = serve_once(ok_body(r#"{"boundary_id":"x","limit":729.0,"version":4}"#));
        let g = GovernedLimits::new(http(port, Some("tok")), Duration::ZERO);
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 729);
        let req = h.join().unwrap();
        assert!(req.starts_with("GET /boundaries/stack.agent.a.tokens_capacity HTTP/1.1"));
        assert!(req.contains("Authorization: Bearer tok"));
    }

    #[test]
    fn http_404_means_nothing_governed_yet() {
        let (port, _h) = serve_once("HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}".into());
        let g = GovernedLimits::new(http(port, None), Duration::ZERO);
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 1000);
        assert_eq!(g.stats().source_errors, 0);
    }

    #[test]
    fn http_errors_and_garbage_fall_back_safely() {
        for resp in [
            "HTTP/1.1 500 Oops\r\n\r\n{}".to_string(),
            "HTTP/1.1 401 Unauthorized\r\n\r\n{}".to_string(),
            "garbage".to_string(),
            ok_body("not json"),
            ok_body(r#"{"limit":"huge"}"#),
            ok_body(r#"{"limit":-1}"#),
        ] {
            let (port, _h) = serve_once(resp.clone());
            let g = GovernedLimits::new(http(port, None), Duration::ZERO);
            assert_eq!(
                g.effective("a", LimitKind::TokensCapacity, 1000),
                1000,
                "{resp}"
            );
        }
    }

    #[test]
    fn http_unreachable_falls_back_to_default() {
        // Bind then drop to get a port that refuses connections.
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let g = GovernedLimits::new(http(port, None), Duration::ZERO);
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 1000);
        assert_eq!(g.stats().source_errors, 1);
    }

    #[test]
    fn http_refuses_header_injection() {
        let src = http(1, Some("a\r\nX-Evil: 1"));
        assert!(src.fetch("stack.agent.a.tokens_capacity").is_err());
        let src = http(1, None);
        assert!(src.fetch("x HTTP/1.1\r\nHost: evil").is_err());
    }

    #[test]
    fn a_silent_server_times_out_instead_of_hanging() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _h = thread::spawn(move || {
            let (_s, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_secs(3));
        });
        let src = HttpSource {
            host: "127.0.0.1".into(),
            port,
            token: None,
            timeout: Duration::from_millis(300),
        };
        let g = GovernedLimits::new(src, Duration::ZERO);
        let t = Instant::now();
        assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 1000);
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_token_is_never_sent_in_the_clear_off_this_machine() {
        // 192.0.2.1 is a documentation address: a client that tried it would time out, not say "refusing".
        let mut src = http(80, Some("tok"));
        src.host = "192.0.2.1".into();
        assert!(src
            .fetch("stack.agent.a.deadline_ns")
            .unwrap_err()
            .contains("refusing"));
        let g = GovernedLimits::new(src, Duration::ZERO);
        assert_eq!(g.effective("a", LimitKind::DeadlineNs, 1000), 1000);
        assert_eq!(g.stats().source_errors, 1);
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use socket2::{Domain, SockAddr, Socket, Type};
        use std::os::unix::net::UnixListener;

        fn sock(name: &str) -> std::path::PathBuf {
            let p = std::env::temp_dir().join(format!("gl-{}-{}.sock", name, std::process::id()));
            let _ = std::fs::remove_file(&p);
            p
        }

        fn source(path: &std::path::Path, ms: u64) -> UnixSource {
            UnixSource {
                path: path.into(),
                token: Some("tok".into()),
                timeout: Duration::from_millis(ms),
            }
        }

        #[test]
        fn reads_the_limit_and_sends_the_token() {
            let path = sock("read");
            let listener = UnixListener::bind(&path).unwrap();
            let h = thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap();
                s.write_all(ok_body(r#"{"limit":729.0}"#).as_bytes())
                    .unwrap();
                String::from_utf8_lossy(&buf[..n]).to_string()
            });
            let g = GovernedLimits::new(source(&path, 2000), Duration::ZERO);
            assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 729);
            let req = h.join().unwrap();
            assert!(req.starts_with("GET /boundaries/stack.agent.a.tokens_capacity HTTP/1.1"));
            assert!(req.contains("Authorization: Bearer tok"));
            // the server is gone: the last good value stands
            assert_eq!(g.effective("a", LimitKind::TokensCapacity, 1000), 729);
            assert_eq!(g.stats().source_errors, 1);
            let _ = std::fs::remove_file(&path);
        }

        #[test]
        fn a_missing_socket_leaves_the_default() {
            let g = GovernedLimits::new(source(&sock("missing"), 500), Duration::ZERO);
            assert_eq!(g.effective("a", LimitKind::DeadlineNs, 1000), 1000);
            assert_eq!(g.stats().source_errors, 1);
        }

        #[test]
        #[cfg(target_os = "linux")] // elsewhere a full queue refuses at once
        fn a_hung_server_with_a_full_queue_does_not_block_the_kernel() {
            let path = sock("hung");
            let new = || Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            let addr = SockAddr::unix(&path).unwrap();
            let listener = new();
            listener.bind(&addr).unwrap();
            listener.listen(1).unwrap(); // and never accepts
            let mut waiting = Vec::new();
            loop {
                let s = new();
                s.set_nonblocking(true).unwrap();
                match s.connect(&addr) {
                    Ok(()) => waiting.push(s),
                    Err(e) => {
                        assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock); // full: a blocking connect waits here
                        break;
                    }
                }
                assert!(waiting.len() < 100, "the queue never filled");
            }
            let t = Instant::now();
            assert!(source(&path, 300)
                .fetch("stack.agent.a.deadline_ns")
                .is_err());
            assert!(
                t.elapsed() >= Duration::from_millis(250),
                "it did not wait at the full queue"
            );
            assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
            let _ = std::fs::remove_file(&path);
        }

        #[test]
        fn refuses_injection_like_the_http_source() {
            let mut src = source(&sock("inject"), 100);
            assert!(src
                .fetch("x HTTP/1.1\r\nHost: evil")
                .unwrap_err()
                .contains("unsafe boundary id"));
            src.token = Some("a\r\nX-Evil: 1".into());
            assert!(src
                .fetch("stack.agent.a.deadline_ns")
                .unwrap_err()
                .contains("unsafe token"));
        }

        /// The same contract check as the HTTP one below, over the server's Unix socket:
        /// GOVERNED_E2E_SOCKET=/path GOVERNED_E2E_TOKEN=... cargo test -p stack-p3-2 -- --ignored e2e_unix
        #[test]
        #[ignore]
        fn e2e_unix_reads_limits_from_the_python_service() {
            let path = std::env::var("GOVERNED_E2E_SOCKET").unwrap();
            let src = UnixSource {
                path: path.into(),
                token: std::env::var("GOVERNED_E2E_TOKEN").ok(),
                timeout: Duration::from_secs(2),
            };
            let g = GovernedLimits::new(src, Duration::ZERO);
            assert_eq!(g.effective("agent-7", LimitKind::TokensCapacity, 1000), 729);
            assert_eq!(g.effective("weird agent/1", LimitKind::DeadlineNs, 100), 81);
            assert_eq!(
                g.effective("unknown-agent", LimitKind::TokensCapacity, 1000),
                1000
            );
            assert_eq!(g.stats().source_errors, 0);
        }
    }

    /// Cross-language contract check against a live adjudication server. Run by hand or by CI:
    /// GOVERNED_E2E_PORT=8765 GOVERNED_E2E_TOKEN=... cargo test -p stack-p3-2 -- --ignored e2e
    /// The server must hold agent-7 (tokens_capacity 729 of 1000) and "weird agent/1" (deadline_ns 81).
    #[test]
    #[ignore]
    fn e2e_reads_limits_from_the_python_service() {
        let port: u16 = std::env::var("GOVERNED_E2E_PORT").unwrap().parse().unwrap();
        let token = std::env::var("GOVERNED_E2E_TOKEN").ok();
        let g = GovernedLimits::new(http(port, token.as_deref()), Duration::ZERO);
        assert_eq!(g.effective("agent-7", LimitKind::TokensCapacity, 1000), 729);
        assert_eq!(g.effective("weird agent/1", LimitKind::DeadlineNs, 100), 81);
        assert_eq!(
            g.effective("unknown-agent", LimitKind::TokensCapacity, 1000),
            1000
        );
        assert_eq!(g.stats().source_errors, 0);
    }
}
