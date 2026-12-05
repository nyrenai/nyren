//! Incident-scoped, read-only answers about this VM for the fix agent, and the incident
//! trace store they draw on.
//!
//! An incident opens when the daemon reports it ([`Registry::open`]). From then on every
//! event of its process tree or unit is appended to `<root>/<incident>/trace.jsonl` (root
//! only, 0700/0600), after the minutes before it from an in-memory ring. The control plane asks
//! questions about the incident ([`Registry::query`]) until it sends `incident_closed`
//! ([`Registry::close`]) or the incident passes its maximum age; both delete the store.

pub mod fs;
pub mod policy;
pub mod procinfo;
pub mod redact;

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nyren_detect::Event;
use nyren_detect::profile::{Evidence as Settings, EvidenceAccess};
use nyren_proto::{Budget, ErrorCode, Evidence, EvidenceError, MAX_RESULT_BYTES, Query, V1};
use serde_json::{Value, json};

use crate::fs::{Ctx, Fail};
use crate::policy::Policy;

pub const STORE_ROOT: &str = "/var/lib/nyren/incidents";

#[derive(Debug, Clone)]
pub struct Limits {
    /// Requests per incident.
    pub requests: u32,
    /// Answer bytes per incident.
    pub bytes: u64,
    /// Trace bytes per incident on disk.
    pub store_bytes: u64,
    /// Trace bytes across incidents on disk.
    pub total_store_bytes: u64,
    /// Open incidents; the oldest is closed for a new one.
    pub max_open: usize,
    /// An incident and its store are deleted this long after it opened.
    pub max_age: Duration,
    /// The ring of events before an incident.
    pub ring_age: Duration,
    pub ring_events: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            requests: 300,
            bytes: 16 * 1024 * 1024,
            store_bytes: 64 * 1024 * 1024,
            total_store_bytes: 256 * 1024 * 1024,
            max_open: 16,
            max_age: Duration::from_secs(2 * 3600),
            ring_age: Duration::from_secs(5 * 60),
            ring_events: 10_000,
        }
    }
}

/// What the daemon knows about an incident when it reports it.
#[derive(Debug, Clone, Default)]
pub struct Opened {
    pub id: String,
    pub target_pid: u32,
    pub target_uid: Option<u32>,
    /// The target's recorded host-managed unit (`host_unit`: the slice chain down to the outermost
    /// unit, e.g. `system.slice/nginx.service`, `nyren.slice/nyrend.service`), not the display
    /// label, if any: events with the same recorded unit belong to the incident. A user/container
    /// unit named like a host service is `None` here (and a sibling delegated sub-slice has a
    /// different chain), so it cannot scope evidence onto the host service.
    pub unit: Option<String>,
    /// Pids of the candidate window.
    pub pids: Vec<u32>,
    /// The target's parent chain: `proc_info` may look at these too.
    pub ancestors: Vec<u32>,
}

pub struct Registry {
    access: EvidenceAccess,
    policy: Policy,
    root: PathBuf,
    proc_root: PathBuf,
    limits: Limits,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    incidents: HashMap<String, Arc<Inc>>,
    ring: VecDeque<Event>,
    stored: u64,
}

struct Inc {
    id: String,
    dir: PathBuf,
    opened: Instant,
    opened_at: SystemTime,
    target_pid: u32,
    target_uid: Option<u32>,
    ancestors: Vec<u32>,
    scope: Mutex<Scope>,
    writer: Mutex<Writer>,
    /// Held for the whole request: one request at a time per incident.
    gate: Mutex<Budget>,
}

struct Writer {
    w: Option<BufWriter<File>>,
    written: u64,
    events: u64,
    dropped: u64,
}

struct Scope {
    pids: HashSet<u32>,
    unit: Option<String>,
}

impl Scope {
    /// The event is of the tree or the unit; its pid joins the tree. The unit match is on the
    /// genuine system unit, not the display label, so a user/container process named like the
    /// incident's host service is not swept into its evidence.
    fn take(&mut self, ev: &Event) -> bool {
        let p = &ev.proc;
        let hit = self.pids.contains(&p.pid)
            || self.pids.contains(&p.ppid)
            || p.ancestry.iter().any(|(a, _)| self.pids.contains(a))
            || (self.unit.is_some() && p.system_unit == self.unit);
        if hit && p.pid > 1 {
            self.pids.insert(p.pid);
        }
        hit
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Incident ids come from the daemon; anything else never becomes a path.
fn safe_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn wall_ns(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64
}

fn rfc3339_ns(ns: u64) -> String {
    humantime::format_rfc3339_millis(UNIX_EPOCH + Duration::from_nanos(ns)).to_string()
}

impl Registry {
    /// Deletes every store a previous run left behind.
    pub fn new(settings: &Settings, root: impl Into<PathBuf>, limits: Limits) -> Self {
        let root = root.into();
        if let Ok(rd) = std::fs::read_dir(&root) {
            for e in rd.flatten() {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
        Registry {
            access: settings.access,
            policy: Policy::new(&settings.allow, &settings.allow_data),
            root,
            proc_root: PathBuf::from("/proc"),
            limits,
            inner: Mutex::new(Inner::default()),
        }
    }

    pub fn with_proc_root(mut self, p: impl Into<PathBuf>) -> Self {
        self.proc_root = p.into();
        self
    }

    pub fn enabled(&self) -> bool {
        self.access != EvidenceAccess::Off
    }

    /// Every enriched event: into the ring, and into each open incident whose tree it is in.
    pub fn record(&self, ev: &Event) {
        if !self.enabled() {
            return;
        }
        let mut inner = lock(&self.inner);
        let horizon = ev.ts.saturating_sub(self.limits.ring_age.as_nanos() as u64);
        while inner
            .ring
            .front()
            .is_some_and(|f| f.ts < horizon || inner.ring.len() >= self.limits.ring_events)
        {
            inner.ring.pop_front();
        }
        inner.ring.push_back(ev.clone());
        let incs: Vec<Arc<Inc>> = inner.incidents.values().cloned().collect();
        for inc in incs {
            if lock(&inc.scope).take(ev) {
                self.append(&mut inner.stored, &inc, ev);
            }
        }
    }

    fn append(&self, stored: &mut u64, inc: &Inc, ev: &Event) {
        let mut w = lock(&inc.writer);
        let Ok(mut line) = serde_json::to_vec(ev) else {
            return;
        };
        line.push(b'\n');
        let n = line.len() as u64;
        if w.written + n > self.limits.store_bytes || *stored + n > self.limits.total_store_bytes {
            w.dropped += 1;
            return;
        }
        if let Some(f) = w.w.as_mut()
            && f.write_all(&line).is_ok()
        {
            w.written += n;
            w.events += 1;
            *stored += n;
        }
    }

    /// The daemon reported this incident. Idempotent.
    pub fn open(&self, o: Opened) {
        if !self.enabled() || !safe_id(&o.id) {
            return;
        }
        let mut inner = lock(&self.inner);
        if inner.incidents.contains_key(&o.id) {
            return;
        }
        while inner.incidents.len() >= self.limits.max_open {
            let Some(oldest) = inner
                .incidents
                .values()
                .min_by_key(|i| i.opened)
                .map(|i| i.id.clone())
            else {
                break;
            };
            self.remove(&mut inner, &oldest);
        }
        let dir = self.root.join(&o.id);
        let file = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.root)
            .and_then(|_| std::fs::DirBuilder::new().mode(0o700).create(&dir))
            .and_then(|_| {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(dir.join("trace.jsonl"))
            });
        let w = match file {
            Ok(f) => Some(BufWriter::new(f)),
            Err(e) => {
                eprintln!("nyrend: evidence store for {}: {e}", o.id);
                None
            }
        };
        let own = std::process::id();
        let pids = std::iter::once(o.target_pid)
            .chain(o.pids.iter().copied())
            .filter(|p| *p > 1 && *p != own)
            .collect();
        let unit = o.unit.filter(|u| u.ends_with(".service"));
        let inc = Arc::new(Inc {
            id: o.id.clone(),
            dir,
            opened: Instant::now(),
            opened_at: SystemTime::now(),
            target_pid: o.target_pid,
            target_uid: o.target_uid,
            // pid 1 is everyone's ancestor: never part of an incident.
            ancestors: o
                .ancestors
                .into_iter()
                .filter(|p| *p > 1 && *p != own)
                .collect(),
            scope: Mutex::new(Scope { pids, unit }),
            writer: Mutex::new(Writer {
                w,
                written: 0,
                events: 0,
                dropped: 0,
            }),
            gate: Mutex::new(Budget {
                requests_left: self.limits.requests,
                bytes_left: self.limits.bytes,
            }),
        });
        let ring: Vec<Event> = inner.ring.iter().cloned().collect();
        let mut stored = inner.stored;
        for ev in &ring {
            if lock(&inc.scope).take(ev) {
                self.append(&mut stored, &inc, ev);
            }
        }
        inner.stored = stored;
        let _ = lock(&inc.writer).w.as_mut().map(Write::flush);
        eprintln!("nyrend: evidence store opened for {}", o.id);
        inner.incidents.insert(o.id, inc);
    }

    fn remove(&self, inner: &mut Inner, id: &str) -> Option<u64> {
        let inc = inner.incidents.remove(id)?;
        let mut w = lock(&inc.writer);
        w.w = None;
        inner.stored = inner.stored.saturating_sub(w.written);
        let _ = std::fs::remove_dir_all(&inc.dir);
        Some(w.written)
    }

    /// `incident_closed`: deletes the store.
    pub fn close(&self, id: &str) -> Result<String, String> {
        let mut inner = lock(&self.inner);
        match self.remove(&mut inner, id) {
            Some(bytes) => {
                eprintln!("nyrend: evidence store for {id} deleted ({bytes} bytes)");
                Ok(format!(
                    "deleted the incident store ({bytes} bytes of trace)"
                ))
            }
            None => Err(format!("no open incident {id}")),
        }
    }

    /// Flushes the stores and deletes those past their maximum age.
    pub fn tick(&self) {
        let mut inner = lock(&self.inner);
        let expired: Vec<String> = inner
            .incidents
            .values()
            .filter(|i| i.opened.elapsed() > self.limits.max_age)
            .map(|i| i.id.clone())
            .collect();
        for id in expired {
            self.remove(&mut inner, &id);
            eprintln!("nyrend: evidence store for {id} deleted (maximum age)");
        }
        for inc in inner.incidents.values() {
            let _ = lock(&inc.writer).w.as_mut().map(Write::flush);
        }
    }

    pub fn is_open(&self, id: &str) -> bool {
        lock(&self.inner).incidents.contains_key(id)
    }

    /// Answers one question. `vm_id` and `command_id` are left empty for the caller.
    pub fn query(&self, incident_id: &str, q: &Query) -> Evidence {
        let fail = |code, detail: String, budget| Evidence {
            v: V1,
            vm_id: String::new(),
            command_id: String::new(),
            incident_id: incident_id.to_owned(),
            ok: false,
            result: None,
            error: Some(EvidenceError { code, detail }),
            truncated: false,
            redactions: 0,
            budget,
        };
        let target = target_of(q);
        if !self.enabled() {
            log(incident_id, q, &target, Err(ErrorCode::Off), 0, 0);
            return fail(
                ErrorCode::Off,
                "evidence access is off in the host profile".into(),
                Budget::default(),
            );
        }
        let Some(inc) = lock(&self.inner).incidents.get(incident_id).cloned() else {
            log(incident_id, q, &target, Err(ErrorCode::Closed), 0, 0);
            return fail(
                ErrorCode::Closed,
                format!("no open incident {incident_id}"),
                Budget::default(),
            );
        };
        let mut gate = lock(&inc.gate);
        if gate.requests_left == 0 {
            log(incident_id, q, &target, Err(ErrorCode::Budget), 0, 0);
            return fail(
                ErrorCode::Budget,
                "the incident's request budget is spent".into(),
                *gate,
            );
        }
        gate.requests_left -= 1;
        match self.run(&inc, q) {
            Err((code, detail)) => {
                log(incident_id, q, &target, Err(code), 0, 0);
                fail(code, detail, *gate)
            }
            Ok((mut v, mut truncated)) => {
                let redactions = redact::redact_value(&mut v);
                truncated |= fit(&mut v);
                let bytes = serde_json::to_vec(&v).map_or(u64::MAX, |b| b.len() as u64);
                if bytes > gate.bytes_left {
                    log(incident_id, q, &target, Err(ErrorCode::Budget), 0, 0);
                    return fail(
                        ErrorCode::Budget,
                        "the incident's byte budget is spent".into(),
                        *gate,
                    );
                }
                gate.bytes_left -= bytes;
                log(incident_id, q, &target, Ok(()), bytes, redactions);
                Evidence {
                    v: V1,
                    vm_id: String::new(),
                    command_id: String::new(),
                    incident_id: incident_id.to_owned(),
                    ok: true,
                    result: Some(v),
                    error: None,
                    truncated,
                    redactions,
                    budget: *gate,
                }
            }
        }
    }

    fn run(&self, inc: &Inc, q: &Query) -> Result<(Value, bool), Fail> {
        let ctx = Ctx {
            policy: &self.policy,
            target_uid: inc.target_uid,
        };
        match q {
            Query::FsStat { path } => ctx.stat(path).map(|v| (v, false)),
            Query::FsList {
                path,
                offset,
                limit,
            } => ctx.list(path, offset.unwrap_or(0), limit.unwrap_or(100)),
            Query::FsRead { path, offset, len } => {
                ctx.read(path, offset.unwrap_or(0), len.unwrap_or(fs::READ_MAX))
            }
            Query::FsGrep {
                path,
                pattern,
                max_matches,
            } => ctx.grep(path, pattern, max_matches.unwrap_or(50)),
            Query::ProcInfo { pid } => {
                let pid = pid.unwrap_or(inc.target_pid);
                let in_scope = pid == inc.target_pid
                    || lock(&inc.scope).pids.contains(&pid)
                    || inc.ancestors.contains(&pid);
                if !in_scope {
                    return Err((
                        ErrorCode::Denied,
                        format!("pid {pid} is not part of this incident"),
                    ));
                }
                let mut v = procinfo::proc_info(&self.proc_root, pid);
                v["target"] = json!(pid == inc.target_pid);
                Ok((v, false))
            }
            Query::TraceQuery { .. } => self.trace(inc, q),
        }
    }

    fn trace(&self, inc: &Inc, q: &Query) -> Result<(Value, bool), Fail> {
        let Query::TraceQuery {
            pid,
            kind,
            since,
            until,
            path_prefix,
            cursor,
            limit,
        } = q
        else {
            unreachable!()
        };
        let time = |s: &Option<String>| -> Result<Option<u64>, Fail> {
            s.as_deref()
                .map(|s| {
                    humantime::parse_rfc3339_weak(s)
                        .map(wall_ns)
                        .map_err(|e| (ErrorCode::Invalid, format!("time {s}: {e}")))
                })
                .transpose()
        };
        let (since, until) = (time(since)?, time(until)?);
        let limit = limit.unwrap_or(100).clamp(1, 200) as usize;
        let cursor = cursor.unwrap_or(0);
        let (events, dropped) = {
            let mut w = lock(&inc.writer);
            let _ = w.w.as_mut().map(Write::flush);
            (w.events, w.dropped)
        };
        let f =
            File::open(inc.dir.join("trace.jsonl")).map_err(|e| (ErrorCode::Io, e.to_string()))?;
        let mut out = Vec::new();
        let mut next = None;
        for (i, line) in BufReader::new(f).lines().enumerate().skip(cursor as usize) {
            let Ok(line) = line else { break };
            if out.len() >= limit {
                next = Some(i as u64);
                break;
            }
            let Ok(ev) = serde_json::from_str::<Event>(&line) else {
                continue;
            };
            if pid.is_some_and(|p| ev.proc.pid != p)
                || since.is_some_and(|s| ev.ts < s)
                || until.is_some_and(|u| ev.ts > u)
            {
                continue;
            }
            let k = serde_json::to_value(&ev.kind).unwrap_or(Value::Null);
            if kind.as_deref().is_some_and(|want| k["type"] != want) {
                continue;
            }
            if let Some(prefix) = path_prefix {
                let p = k
                    .get("path")
                    .or_else(|| k.get("filename"))
                    .and_then(Value::as_str);
                if !p.is_some_and(|p| p.starts_with(prefix.as_str())) {
                    continue;
                }
            }
            out.push(json!({
                "seq": i,
                "ts": rfc3339_ns(ev.ts),
                "pid": ev.proc.pid,
                "ppid": ev.proc.ppid,
                "comm": ev.proc.comm,
                "exe": ev.proc.exe,
                "uid": ev.proc.uid,
                "unit": ev.proc.unit,
                "cmdline": ev.proc.cmdline,
                "event": k,
            }));
        }
        let mut v = json!({
            "incident_opened": humantime::format_rfc3339_seconds(inc.opened_at).to_string(),
            "events_stored": events,
            "events_dropped_store_full": dropped,
            "events": out,
        });
        if let Some(n) = next {
            v["next_cursor"] = json!(n);
        }
        Ok((v, false))
    }
}

fn target_of(q: &Query) -> String {
    match q {
        Query::FsStat { path }
        | Query::FsList { path, .. }
        | Query::FsRead { path, .. }
        | Query::FsGrep { path, .. } => path.clone(),
        Query::ProcInfo { pid } => pid.map_or("target".into(), |p| format!("pid {p}")),
        Query::TraceQuery { pid, .. } => pid.map_or("all".into(), |p| format!("pid {p}")),
    }
}

/// One journal line per request; never content.
fn log(
    inc: &str,
    q: &Query,
    target: &str,
    res: Result<(), ErrorCode>,
    bytes: u64,
    redactions: u32,
) {
    let mut t = target.to_owned();
    fs::cut(&mut t, 200);
    match res {
        Ok(()) => eprintln!(
            "nyrend: evidence {inc} {} {t:?} ok bytes={bytes} redactions={redactions}",
            q.op()
        ),
        Err(code) => eprintln!("nyrend: evidence {inc} {} {t:?} refused {code:?}", q.op()),
    }
}

/// Shrinks a result to [`MAX_RESULT_BYTES`]: pops the longest list's tail, else halves the
/// longest string. True if anything was cut.
fn fit(v: &mut Value) -> bool {
    let len = |v: &Value| serde_json::to_vec(v).map_or(usize::MAX, |b| b.len());
    let mut cut = false;
    while len(v) > MAX_RESULT_BYTES {
        let Some(o) = v.as_object_mut() else { break };
        if let Some(a) = o
            .values_mut()
            .filter_map(Value::as_array_mut)
            .filter(|a| !a.is_empty())
            .max_by_key(|a| a.len())
        {
            let n = a.len();
            a.truncate(n - (n / 8).max(1));
        } else if let Some(s) = o
            .values_mut()
            .filter_map(|x| match x {
                Value::String(s) if s.len() > 64 => Some(s),
                _ => None,
            })
            .max_by_key(|s| s.len())
        {
            let n = s.len() / 2;
            fs::cut(s, n);
        } else {
            break;
        }
        cut = true;
    }
    cut
}

#[cfg(test)]
mod tests;
