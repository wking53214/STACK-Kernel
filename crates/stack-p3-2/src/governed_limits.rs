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
// - A limit goes back UP only with proof (P3-2 deadline contract v1, rule 4): the reply must carry the newest
//   approved raise, with a named and authenticated approver, newer than anything this kernel has accepted.
//   "Nothing governed" after a limit was seen is an unapproved raise too, and is refused the same way.
// - `governed_deadline` is the strict reader for a kernel that really kills: where `effective` falls back to
//   the default, it says the limit is unknown, so the caller can hold the run instead of loosening it.
// - Reads are cached for `ttl`, so the hot path does not wait on the network.
// - A slow service delays only the agent being asked about. No lock is held while the service is asked, and the
//   whole exchange has one time limit, however slowly the reply arrives.
// - `governed_deadline` holds an agent whose tighter limit is not in the saved file: a restart would forget it.
//
// Transport: `UnixSource` (the service's Unix socket, same machine, nothing on a network) is the one to
// use. `HttpSource` is plain HTTP and will not send a token anywhere but loopback. This crate speaks no
// TLS; for a service on another machine see GOVERNED_LIMITS.md, "Transport".

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Condvar, Mutex, MutexGuard};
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

/// Agents the strict reader ([`GovernedLimits::governed_deadline`]) keeps at most; a further new agent is unknown.
pub const AGENT_CACHE_LIMIT: usize = 65_536;
/// Questions open to the service at once, at most. One more is not asked: it counts as no answer.
pub const OPEN_QUESTION_LIMIT: usize = 64;

/// Where limits come from. `Ok(None)` means "no such boundary yet" (nothing has been tightened). A value is either
/// the limit alone, or the service's whole reply (`limit`, `version`, `last_raise`). A limit alone can never go up.
pub trait LimitSource: Send + Sync {
    fn fetch(&self, boundary_id: &str) -> Result<Option<serde_json::Value>, String>;
}

/// Reads a JSON file shaped `{"<boundary id>": <limit, or the service's whole reply>}`. Useful where the service writes a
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
    /// For the whole exchange, from connecting to the last byte. Looking up a host name is not covered.
    pub timeout: Duration,
}

const MAX_RESPONSE_BYTES: u64 = 64 * 1024;

impl LimitSource for HttpSource {
    fn fetch(&self, boundary_id: &str) -> Result<Option<serde_json::Value>, String> {
        let req = request(boundary_id, &self.host, self.token.as_deref())?;
        let until = end_of(self.timeout)?;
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
        let left = time_left(until).map_err(|e| e.to_string())?;
        let stream = TcpStream::connect_timeout(&addr, left).map_err(|e| e.to_string())?;
        exchange(Within { stream, until }, &req)
    }
}

/// `GET /boundaries/<id>` over the server's Unix socket (`ADJUDICATION_UNIX_SOCKET`). Nothing crosses a
/// network, and the socket file's owner and mode decide who may connect. Whoever can create a file at
/// `path` can pose as the service, so keep it in a directory only the service's user can write to.
#[cfg(unix)]
pub struct UnixSource {
    pub path: std::path::PathBuf,
    pub token: Option<String>,
    /// For the whole exchange, from connecting to the last byte.
    pub timeout: Duration,
}

#[cfg(unix)]
impl LimitSource for UnixSource {
    fn fetch(&self, boundary_id: &str) -> Result<Option<serde_json::Value>, String> {
        use socket2::{Domain, SockAddr, Socket, Type};
        let req = request(boundary_id, "localhost", self.token.as_deref())?;
        // std's UnixStream::connect has no timeout, and connecting to a hung server whose queue is full
        // blocks for ever. On Linux a send timeout set first bounds it.
        let until = end_of(self.timeout)?;
        let stream = Socket::new(Domain::UNIX, Type::STREAM, None).map_err(|e| e.to_string())?;
        time_left(until)
            .and_then(|left| stream.limit_next(left))
            .map_err(|e| e.to_string())?;
        let addr = SockAddr::unix(&self.path).map_err(|e| e.to_string())?;
        stream.connect(&addr).map_err(|e| e.to_string())?;
        exchange(Within { stream, until }, &req)
    }
}

fn end_of(timeout: Duration) -> Result<Instant, String> {
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| "timeout too long".into())
}

fn time_left(until: Instant) -> std::io::Result<Duration> {
    match until.saturating_duration_since(Instant::now()) {
        Duration::ZERO => Err(std::io::ErrorKind::TimedOut.into()),
        // Below a microsecond a socket reads the value as zero, and zero means "wait for ever".
        left => Ok(left.max(Duration::from_millis(1))),
    }
}

trait LimitNext {
    /// The next read or write waits at most this long.
    fn limit_next(&self, left: Duration) -> std::io::Result<()>;
}

impl LimitNext for TcpStream {
    fn limit_next(&self, left: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(left))?;
        self.set_write_timeout(Some(left))
    }
}

#[cfg(unix)]
impl LimitNext for socket2::Socket {
    fn limit_next(&self, left: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(left))?;
        self.set_write_timeout(Some(left))
    }
}

/// A connection with one end time for everything on it. A socket's own timeout starts again with every read, so a
/// service that sent one byte at a time could otherwise keep the reader for hours.
struct Within<S> {
    stream: S,
    until: Instant,
}

impl<S: Read + LimitNext> Read for Within<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.limit_next(time_left(self.until)?)?;
        self.stream.read(buf)
    }
}

impl<S: Write + LimitNext> Write for Within<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.limit_next(time_left(self.until)?)?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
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
            Ok(Some(doc)) // the whole reply; one without a usable limit is junk, not "nothing governed"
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
    /// Times a higher limit was refused because no valid approval came with it.
    pub raise_refused: u64,
    /// Times a higher limit was accepted with its approval.
    pub raise_accepted: u64,
    /// Times the strict reader had no limit to give.
    pub unknown: u64,
    /// Times the service was not asked because [`OPEN_QUESTION_LIMIT`] questions were open.
    pub not_asked: u64,
    /// Times the strict reader held an agent because its tighter limit could not be saved. Fix the disk to end it.
    pub held_not_saved: u64,
    /// Limits that are not safely in the snapshot file at this moment. Back to 0 when saving works again.
    pub not_saved_now: u64,
}

struct Entry {
    value: Option<u64>, // last good governed value
    version: u64,       // newest service version accepted; 0 when the source gives none
    checked: Instant,
    known: bool, // the service, or a saved value, has answered for this id at least once
    confirmed: bool, // the last answer was usable and accepted
    on_disk: Option<u64>, // the longest limit the saved file may hold for this id
}

/// What the strict reader knows about an agent's deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeadlineReading {
    /// The governed deadline in nanoseconds, or `None` when the service said nothing is governed. Not compared with
    /// any ceiling or floor: the caller holds those.
    pub limit_ns: Option<u64>,
    /// The service's version of it; 0 when the source gives none.
    pub version: u64,
    /// False when this is the last known answer and the newest one was missing, unusable or refused.
    pub confirmed: bool,
}

/// Why the strict reader gives no deadline. The caller holds the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoReading {
    /// The kernel has no answer for this agent, not even an old one. Not the same as "nothing governed".
    UnknownLimit,
    /// The limit is known and could not be saved, so a restart could bring back a longer one or none.
    LimitNotSaved,
}
pub use NoReading::{LimitNotSaved, UnknownLimit};

struct Reply {
    limit: u64,
    version: u64,
    raise: Option<(u64, u64)>, // (version, limit) of the newest properly approved raise
}

/// A usable reply, or `None` for junk. An approval counts only if it names a person whose identity was checked.
fn parse_reply(v: &serde_json::Value) -> Option<Reply> {
    let Some(doc) = v.as_object() else {
        return parse_limit(v).map(|limit| Reply {
            limit,
            version: 0,
            raise: None,
        });
    };
    let version = match doc.get("version") {
        None => 0,
        Some(n) => n.as_u64()?,
    };
    let text = |r: &serde_json::Value, k: &str| {
        r.get(k)
            .and_then(|s| s.as_str())
            .is_some_and(|s| !s.trim().is_empty())
    };
    let raise = doc.get("last_raise").and_then(|r| {
        let approved = text(r, "approval_id")
            && text(r, "approved_by")
            && r.get("approver_verified").and_then(|b| b.as_bool()) == Some(true);
        let at = r.get("version")?.as_u64()?;
        let limit = parse_limit(r.get("limit")?)?;
        (approved && at <= version).then_some((at, limit))
    });
    Some(Reply {
        limit: parse_limit(doc.get("limit")?)?,
        version,
        raise,
    })
}

impl Entry {
    /// Takes an answer. Lower or equal is always taken. Higher is taken only when this kernel knows which version it
    /// holds and the reply carries an approved raise newer than that, to at least this value. Returns false when a
    /// raise was refused; the old value then stands.
    fn accept(&mut self, r: &Reply, stats: &mut LimitStats) -> bool {
        if self.value.is_some_and(|held| r.limit > held) {
            let proven = self.version > 0
                && r.raise
                    .is_some_and(|(at, limit)| at > self.version && r.limit <= limit);
            if !proven {
                stats.raise_refused += 1;
                return false;
            }
            stats.raise_accepted += 1;
        }
        self.value = Some(r.limit);
        self.version = self.version.max(r.version);
        true
    }

    /// After a restart the saved file gives this limit, a shorter one, or (if it had to be removed) none.
    fn survives_a_restart(&self) -> bool {
        self.value
            .is_none_or(|v| self.on_disk.is_some_and(|d| d <= v))
    }
}

/// The limits by boundary id, the counters, the questions open right now (id to question number), and the number of
/// the newest question.
struct State(
    HashMap<String, Entry>,
    LimitStats,
    HashMap<String, u64>,
    u64,
);

pub struct GovernedLimits<S: LimitSource> {
    source: S,
    ttl: Duration,
    state: Mutex<State>,
    answered: Condvar,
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

/// Makes a rename or removal of `path` survive a power cut.
fn sync_dir_of(path: &std::path::Path) -> std::io::Result<()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    std::fs::File::open(dir.unwrap_or(std::path::Path::new(".")))?.sync_all()
}

impl<S: LimitSource> GovernedLimits<S> {
    pub fn new(source: S, ttl: Duration) -> Self {
        Self {
            source,
            ttl,
            state: Mutex::new(State(
                HashMap::new(),
                LimitStats::default(),
                HashMap::new(),
                0,
            )),
            answered: Condvar::new(),
            deadline_floor: None,
            snapshot: None,
        }
    }

    pub fn stats(&self) -> LimitStats {
        let Ok(guard) = self.state.lock() else {
            return LimitStats::default();
        };
        let mut stats = guard.1.clone();
        if self.snapshot.is_some() {
            stats.not_saved_now =
                guard.0.values().filter(|e| !e.survives_a_restart()).count() as u64;
        }
        stats
    }

    /// Opt in to a kernel-side floor on the whole-agent deadline: a governed deadline below `ratio` x default is raised
    /// to it. Off unless called, so existing behavior is unchanged. A ratio outside (0, 1] is ignored.
    pub fn with_deadline_floor(mut self, ratio: f64) -> Self {
        if ratio.is_finite() && ratio > 0.0 && ratio <= 1.0 {
            self.deadline_floor = Some(ratio);
        }
        self
    }

    /// Keep the last good governed values and their versions in a file so a restart does not forget them (limit F3 of
    /// the Round 23 proposal).
    /// On start the file is read and every value goes through the same checks as a live one (positive, at most the
    /// default, at least the floor), so a damaged or edited file can only produce a limit between the floor and the default.
    /// Restored values are treated as stale: the first lookup asks the service. A restart is not a way to loosen: a
    /// larger answer needs the same approval as at any other time, and "nothing governed" does not clear them. To forget
    /// a limit on purpose, stop the kernel and remove the file.
    /// A bad or missing file is ignored (default applies) and counted. Written only when a value changes.
    pub fn with_snapshot(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        let path = path.into();
        let now = Instant::now();
        let stale = now
            .checked_sub(self.ttl + Duration::from_secs(1))
            .unwrap_or(now);
        if let Ok(text) = std::fs::read_to_string(&path) {
            let State(map, stats, ..) = &mut *self.state.lock().unwrap();
            match serde_json::from_str::<HashMap<String, serde_json::Value>>(&text) {
                Ok(items) => {
                    for (id, v) in items.into_iter().take(AGENT_CACHE_LIMIT) {
                        let id_ok = !id.is_empty()
                            && id.len() <= 256
                            && id.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-'
                            });
                        match (id_ok, parse_reply(&v)) {
                            (true, Some(r)) => {
                                map.insert(
                                    id,
                                    Entry {
                                        value: Some(r.limit),
                                        version: r.version,
                                        checked: stale,
                                        known: true,
                                        confirmed: false,
                                        on_disk: Some(r.limit),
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

    fn write_snapshot(&self, map: &mut HashMap<String, Entry>, stats: &mut LimitStats) {
        let Some(path) = &self.snapshot else { return };
        let items: HashMap<&String, serde_json::Value> = map
            .iter()
            .filter_map(|(k, e)| {
                e.value
                    .map(|v| (k, serde_json::json!({ "limit": v, "version": e.version })))
            })
            .collect();
        let tmp = path.with_extension("tmp");
        // Synced before and after the rename: after a power cut the file is the old one or this one, never a torn one,
        // and once this returns it is this one, so a crash cannot bring back a looser limit.
        let save = |bytes: Vec<u8>| -> std::io::Result<()> {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)?;
            sync_dir_of(path)
        };
        let ok = serde_json::to_vec(&items).is_ok_and(|b| save(b).is_ok());
        for e in map.values_mut() {
            // A write that failed may still have reached the disk, so the file holds the old limit or the new one.
            e.on_disk = match ok {
                true => e.value,
                false => e.on_disk.zip(e.value).map(|(old, new)| old.max(new)),
            };
        }
        if ok {
            return;
        }
        stats.snapshot_write_errors += 1;
        // The hold ends with this process and the file does not. If it may give a longer limit than the one held now,
        // it has to go: the next kernel then knows no limit and asks, for this agent and all the others. Removing a
        // file works on a full disk. Where even that is refused, nothing here can tell the next kernel.
        let may_loosen = |e: &Entry| e.on_disk.zip(e.value).is_some_and(|(d, v)| d > v);
        if map.values().any(may_loosen) && std::fs::remove_file(path).is_ok() {
            let _ = sync_dir_of(path);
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

    /// The strict reading of one agent's deadline, for a kernel that enforces it. It never substitutes a default. The
    /// caller must hold the run on `Err`: [`UnknownLimit`] means no answer was ever had for this agent (a restart that
    /// lost its saved limits while the service is down, say), [`LimitNotSaved`] that there is a snapshot file and the
    /// limit is not safely in it (saving is tried again on every call). The caller also applies its own ceiling and
    /// floor.
    pub fn governed_deadline(&self, agent_id: &str) -> Result<DeadlineReading, NoReading> {
        let id = boundary_id(agent_id, LimitKind::DeadlineNs);
        let mut guard = self.state.lock().map_err(|_| UnknownLimit)?;
        let State(map, stats, open, _) = &mut *guard;
        if !map.contains_key(&id) && map.len() >= AGENT_CACHE_LIMIT {
            // Names nobody governs are forgotten first, so a flood of made-up names cannot lock real ones out. A
            // limit that is held is never forgotten, nor is one being asked about.
            map.retain(|k, e| e.value.is_some() || open.contains_key(k));
            if map.len() >= AGENT_CACHE_LIMIT {
                stats.unknown += 1;
                return Err(UnknownLimit);
            }
        }
        let mut guard = self.refresh(guard, &id).ok_or(UnknownLimit)?;
        let State(map, stats, ..) = &mut *guard;
        let at_risk = |map: &HashMap<String, Entry>| {
            self.snapshot.is_some() && map.get(&id).is_some_and(|e| !e.survives_a_restart())
        };
        if at_risk(map) {
            self.write_snapshot(map, stats);
            if at_risk(map) {
                stats.held_not_saved += 1;
                return Err(LimitNotSaved);
            }
        }
        match map.get(&id).filter(|e| e.known) {
            Some(e) => Ok(DeadlineReading {
                limit_ns: e.value,
                version: e.version,
                confirmed: e.confirmed,
            }),
            None => {
                stats.unknown += 1;
                Err(UnknownLimit)
            }
        }
    }

    /// Asks the source about `id` unless the last answer is younger than the ttl, and takes what it may take. The lock
    /// is given back while the source is asked, so only callers with the same `id` wait: they share the one question
    /// and its answer, also when it is no answer. `None` if the lock is poisoned.
    fn refresh<'a>(
        &'a self,
        mut guard: MutexGuard<'a, State>,
        id: &str,
    ) -> Option<MutexGuard<'a, State>> {
        while let Some(&question) = guard.2.get(id) {
            guard = self
                .answered
                .wait_while(guard, |s| s.2.get(id) == Some(&question))
                .ok()?;
            if guard.0.contains_key(id) {
                return Some(guard);
            }
        }
        let asked = Instant::now();
        let State(map, stats, open, newest) = &mut *guard;
        if map
            .get(id)
            .is_some_and(|e| asked.duration_since(e.checked) < self.ttl)
        {
            return Some(guard);
        }
        if open.len() >= OPEN_QUESTION_LIMIT {
            stats.not_asked += 1;
            if let Some(e) = map.get_mut(id) {
                e.confirmed = false;
            }
            return Some(guard);
        }
        *newest += 1;
        open.insert(id.to_string(), *newest);
        // Holds the place in the bounded map until the answer is here.
        map.entry(id.to_string()).or_insert(Entry {
            value: None,
            version: 0,
            checked: asked,
            known: false,
            confirmed: false,
            on_disk: None,
        });
        drop(guard);

        // A source that panics must not leave the question open for ever.
        let fetch = std::panic::AssertUnwindSafe(|| self.source.fetch(id));
        let result =
            std::panic::catch_unwind(fetch).unwrap_or_else(|_| Err("source panicked".into()));

        let Ok(mut guard) = self.state.lock() else {
            self.answered.notify_all();
            return None;
        };
        let State(map, stats, open, _) = &mut *guard;
        open.remove(id);
        self.answered.notify_all();
        let entry = map.get_mut(id)?;
        entry.checked = asked; // also on failure: do not hammer a down service
        entry.confirmed = false;
        let before = (entry.value, entry.version);
        match result {
            Err(_) => stats.source_errors += 1,
            Ok(None) => {
                stats.fetched += 1;
                entry.known = true;
                if entry.value.is_some() {
                    stats.raise_refused += 1; // the service forgot a limit this kernel holds: not an approved raise
                } else {
                    entry.confirmed = true;
                }
            }
            Ok(Some(v)) => match parse_reply(&v) {
                Some(r) => {
                    stats.fetched += 1;
                    entry.known = true;
                    entry.confirmed = entry.accept(&r, stats);
                }
                None => stats.invalid_values += 1,
            },
        }
        if (entry.value, entry.version) != before {
            self.write_snapshot(map, stats);
        }
        Some(guard)
    }

    fn lookup(&self, id: &str, default: u64, floor: Option<u64>, is_class: bool) -> u64 {
        // A poisoned lock means another thread panicked; stay on the safe default.
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => return default,
        };
        if is_class && !guard.0.contains_key(id) && guard.0.len() >= CLASS_CACHE_LIMIT {
            guard.1.class_cache_full += 1;
            return default;
        }
        let Some(mut guard) = self.refresh(guard, id) else {
            return default;
        };
        let State(map, stats, ..) = &mut *guard;
        match map.get(id).and_then(|e| e.value) {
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

    // Replaces `a_later_larger_value_below_the_ceiling_is_accepted` (William's ruling, 2026-12-28: a limit goes back up
    // only with a named person's approval attached). The old test let any higher number through.
    fn reply(limit: u64, version: u64, raise: serde_json::Value) -> serde_json::Value {
        serde_json::json!({"limit": limit, "version": version, "last_raise": raise})
    }
    fn approved(version: u64, limit: u64) -> serde_json::Value {
        serde_json::json!({"version": version, "limit": limit, "approval_id": "g-1", "approved_by": "alice",
                           "approver_verified": true})
    }
    fn after(first: serde_json::Value, second: serde_json::Value) -> (u64, LimitStats) {
        let g = GovernedLimits::new(
            Scripted::new(vec![Ok(Some(first)), Ok(Some(second))]),
            Duration::ZERO,
        );
        g.effective("a", LimitKind::DeadlineNs, 1000);
        (g.effective("a", LimitKind::DeadlineNs, 1000), g.stats())
    }

    #[test]
    fn a_larger_value_without_a_valid_approval_is_refused_and_counted() {
        let null = serde_json::Value::Null;
        let with = |key: &str, v: serde_json::Value| {
            let mut a = approved(3, 900);
            a[key] = v;
            reply(900, 3, a)
        };
        let mut nobody = approved(3, 900);
        nobody.as_object_mut().unwrap().remove("approved_by");
        for (why, second) in [
            ("a bare number", j("900")),
            ("no approval", reply(900, 3, null.clone())),
            ("nobody named", reply(900, 3, nobody)),
            ("a blank name", with("approved_by", j("\" \""))),
            (
                "a name nobody checked",
                with("approver_verified", j("false")),
            ),
            (
                "checked only as text",
                with("approver_verified", j("\"true\"")),
            ),
            ("no approval id", with("approval_id", j("\"\""))),
            (
                "an approval this kernel already passed",
                reply(900, 3, approved(2, 900)),
            ),
            (
                "an approval from the future",
                reply(900, 3, approved(9, 900)),
            ),
            ("more than was approved", reply(901, 3, approved(3, 900))),
            ("an old version", reply(900, 1, approved(1, 900))),
        ] {
            let (got, stats) = after(reply(500, 2, null.clone()), second);
            assert_eq!(got, 500, "{why}");
            assert_eq!((stats.raise_refused, stats.raise_accepted), (1, 0), "{why}");
        }
        // The held value came without a version, so nothing can be shown to be newer than it.
        assert_eq!(after(j("500"), reply(900, 3, approved(3, 900))).0, 500);
    }

    #[test]
    fn an_approved_raise_is_followed_but_never_past_the_ceiling() {
        let null = serde_json::Value::Null;
        let (got, stats) = after(reply(500, 2, null.clone()), reply(900, 3, approved(3, 900)));
        assert_eq!(
            (got, stats.raise_accepted, stats.raise_refused),
            (900, 1, 0)
        );
        // The raise came and was tightened again before this kernel looked.
        assert_eq!(
            after(reply(500, 2, null.clone()), reply(810, 4, approved(3, 900))).0,
            810
        );
        let (got, stats) = after(reply(500, 2, null), reply(5000, 3, approved(3, 5000)));
        assert_eq!((got, stats.above_ceiling), (1000, 1));
    }

    #[test]
    fn an_approval_cannot_be_used_twice() {
        let null = serde_json::Value::Null;
        let g = GovernedLimits::new(
            Scripted::new(vec![
                Ok(Some(reply(500, 2, null))),
                Ok(Some(reply(900, 3, approved(3, 900)))),
                Ok(Some(reply(400, 4, approved(3, 900)))),
                Ok(Some(reply(900, 5, approved(3, 900)))), // the same old approval again
            ]),
            Duration::ZERO,
        );
        let seen: Vec<u64> = (0..4)
            .map(|_| g.effective("a", LimitKind::DeadlineNs, 1000))
            .collect();
        assert_eq!(seen, [500, 900, 400, 400]);
    }

    #[test]
    fn a_service_that_forgets_a_limit_does_not_raise_it() {
        let g = GovernedLimits::new(
            Scripted::new(vec![Ok(Some(j("500"))), Ok(None)]),
            Duration::ZERO,
        );
        g.governed_deadline("a").unwrap();
        let r = g.governed_deadline("a").unwrap();
        assert_eq!((r.limit_ns, r.confirmed), (Some(500), false));
        assert_eq!(g.stats().raise_refused, 1);
    }

    #[test]
    fn the_strict_reader_tells_unknown_from_ungoverned_and_from_old_news() {
        let g = GovernedLimits::new(
            Scripted::new(vec![
                Err("down".into()),
                Ok(Some(j(r#"{"error":"odd reply"}"#))),
                Ok(None),
                Ok(Some(reply(700, 2, serde_json::Value::Null))),
                Err("down".into()),
                Ok(Some(j("\"junk\""))),
            ]),
            Duration::ZERO,
        );
        let read = || {
            g.governed_deadline("a")
                .map(|r| (r.limit_ns, r.version, r.confirmed))
        };
        assert_eq!(read(), Err(UnknownLimit)); // down, never answered: not a default
        assert_eq!(read(), Err(UnknownLimit)); // a reply with no limit in it is not "nothing governed"
        assert_eq!(read(), Ok((None, 0, true)));
        assert_eq!(read(), Ok((Some(700), 2, true)));
        assert_eq!(read(), Ok((Some(700), 2, false)));
        assert_eq!(read(), Ok((Some(700), 2, false)));
        assert_eq!(g.stats().unknown, 2);
    }

    #[test]
    fn the_strict_reader_has_a_bounded_memory_and_a_full_one_is_unknown_not_unlimited() {
        struct Fixed(Option<serde_json::Value>);
        impl LimitSource for Fixed {
            fn fetch(&self, _: &str) -> Result<Option<serde_json::Value>, String> {
                Ok(self.0.clone())
            }
        }
        let fill = |v| {
            let g = GovernedLimits::new(Fixed(v), Duration::from_secs(600));
            for i in 0..AGENT_CACHE_LIMIT {
                g.governed_deadline(&format!("a{i}")).unwrap();
            }
            g
        };
        let governed = fill(Some(j("500")));
        assert_eq!(governed.governed_deadline("one-more"), Err(UnknownLimit));
        assert!(governed.governed_deadline("a0").is_ok());
        assert_eq!(governed.state.lock().unwrap().0.len(), AGENT_CACHE_LIMIT);
        // A flood of names nobody governs makes room for the next one instead.
        let junk = fill(None);
        assert!(junk.governed_deadline("one-more").is_ok());
        assert_eq!(junk.state.lock().unwrap().0.len(), 1);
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
    fn the_last_moment_before_the_cutoff_is_never_rounded_to_no_limit_at_all() {
        let left: Vec<_> = (0..100)
            .filter_map(|_| time_left(Instant::now() + Duration::from_micros(500)).ok())
            .collect();
        assert!(!left.is_empty());
        assert!(left.iter().all(|l| *l >= Duration::from_millis(1)));
        assert!(time_left(Instant::now()).is_err());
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
