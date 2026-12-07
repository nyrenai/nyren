//! The daemon's uplink to the control plane: dials out, heartbeats, ships queued
//! events and replies, and runs control plane commands through [`Containment::act`].

mod contain;
pub mod https;
pub mod licence;
mod queue;
mod ws;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use nyren_proto::{
    Budget, CommandAction, Down, ErrorCode, Evidence, EvidenceError, FpCheck, FpVerdict, Licence,
    LicenceState, NyrenEvent, Protection, Query, Sensors, Up, V1, decode_line, encode_line,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

pub use contain::{Call, Containment, RecordingContain, Target, Verdict};
pub use ws::{
    AGENT_VERSION_HEADER, DEAD_AFTER, MACHINE_ID_HEADER, PING_EVERY, Refused, Ws, tls_config,
    with_roots,
};

use licence::{Gate, Transition};
use queue::OutQueue;

/// Read-only answers about an open incident (`evidence_request`, `incident_closed`).
/// Network input reaches this and [`Containment::act`] only; it holds no containment.
pub trait EvidenceSource: Send + Sync {
    /// `vm_id` and `command_id` of the answer are filled in by the uplink.
    fn query(&self, incident_id: &str, q: &Query) -> Evidence;
    fn close(&self, incident_id: &str) -> Result<String, String>;
}

pub struct Config {
    /// The control plane: `host:port` or `tcp://host:port` (NDJSON over TCP), or
    /// `wss://host/path` (one WebSocket text frame per line, over TLS).
    pub control_plane: String,
    pub heartbeat_every: Duration,
    /// `licence_request` goes out once after each connect, then at this interval.
    pub licence_every: Duration,
    /// Sent with each `licence_request`; never logged.
    pub licence_key: Option<String>,
    /// The licence gate; `None`: the gate is off and the daemon is always fully protected.
    pub licence_gate: Option<Gate>,
    pub queue_cap: usize,
    pub machine_id_path: PathBuf,
    /// Used when `machine_id_path` cannot be read (macOS, tests).
    pub fallback_vm_id: String,
    pub agent_version: String,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
    /// `None`: every `evidence_request` is answered `off`.
    pub evidence: Option<Arc<dyn EvidenceSource>>,
    /// TLS for `wss://` and the gateway; `None`: [`tls_config`].
    pub tls: Option<Arc<rustls::ClientConfig>>,
    /// One line on how the last connect went, rewritten when that changes: `<pid> accepted 0 -`,
    /// `<pid> refused <http status> <reason>`, or `<pid> failed <http status or 0> <reason>` for
    /// no answer, a 429 or a 5xx; the reason is one of a fixed set (never text from the network).
    /// `None`: not written.
    pub status_path: Option<PathBuf>,
}

impl Config {
    pub fn new(control_plane: impl Into<String>) -> Self {
        Config {
            control_plane: control_plane.into(),
            heartbeat_every: Duration::from_secs(2),
            licence_every: licence::CHECK_EVERY,
            licence_key: None,
            licence_gate: None,
            queue_cap: 1024,
            machine_id_path: PathBuf::from("/etc/machine-id"),
            fallback_vm_id: "unknown-vm".into(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            backoff_min: Duration::from_millis(250),
            backoff_max: Duration::from_secs(10),
            evidence: None,
            tls: None,
            status_path: None,
        }
    }

    fn vm_id(&self) -> String {
        std::fs::read_to_string(&self.machine_id_path)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.fallback_vm_id.clone())
    }
}

/// A connected byte stream. TLS goes behind [`Transport`] when it is needed.
pub trait Conn: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Conn for T {}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait Transport: Send + Sync + 'static {
    fn connect(&self) -> BoxFuture<'_, io::Result<Box<dyn Conn>>>;
}

/// Whether `addr` names a transport the uplink speaks.
pub fn check_address(addr: &str) -> Result<(), String> {
    match addr.split_once("://") {
        None => Ok(()),
        Some(("tcp" | "wss", rest)) if !rest.is_empty() => Ok(()),
        Some(("ws", _)) => Err(format!("{addr}: plain ws:// is not supported, use wss://")),
        _ => Err(format!(
            "{addr}: expected host:port, tcp://host:port or wss://host/path"
        )),
    }
}

pub struct Tcp(pub String);

impl Transport for Tcp {
    fn connect(&self) -> BoxFuture<'_, io::Result<Box<dyn Conn>>> {
        Box::pin(async move {
            let s = TcpStream::connect(&self.0).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as Box<dyn Conn>)
        })
    }
}

/// Monotonic since the uplink started; bumped on the daemon's hot path.
#[derive(Debug, Default)]
pub struct Counters {
    pub events_watched: AtomicU64,
    pub candidates_scanned: AtomicU64,
}

type SharedContain = Arc<Mutex<dyn Containment + Send>>;

struct Shared {
    vm_id: String,
    agent_version: String,
    heartbeat_every: Duration,
    licence_every: Duration,
    licence_key: Option<String>,
    licence: Mutex<Option<Licence>>,
    gate: Mutex<Option<Gate>>,
    transitions: Mutex<Vec<Transition>>,
    backoff: (Duration, Duration),
    seq: AtomicU64,
    enforcing: AtomicBool,
    protection: Mutex<Option<Protection>>,
    stopping: AtomicBool,
    sensors: Mutex<Option<Sensors>>,
    counters: Arc<Counters>,
    started_at: String,
    model: Mutex<Option<String>>,
    queue: Mutex<OutQueue>,
    wake: Notify,
    contain: SharedContain,
    frozen: Mutex<HashSet<String>>,
    /// False-positive checks waiting for the gateway, by `check_id`, with their incident. A
    /// check stays here across its attempts and reconnects until its waiter ends.
    fp_pending: Mutex<HashMap<String, (String, mpsc::UnboundedSender<FpVerdict>)>>,
    fp_seq: AtomicU64,
    connected: AtomicBool,
    /// Connected, and how many connections so far: retries watch it for drops and reconnects.
    link: watch::Sender<(bool, u64)>,
    evidence: Option<Arc<dyn EvidenceSource>>,
    tls: Option<Arc<rustls::ClientConfig>>,
    status_path: Option<PathBuf>,
}

fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Shared {
    fn enqueue(&self, m: Up) {
        if let Some(dropped) = lock(&self.queue).push(m) {
            debug!(?dropped, "uplink queue full, dropped");
        }
        self.wake.notify_one();
    }
}

/// Handle to the running uplink. Dropping it stops the connection task.
pub struct Uplink {
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Drop for Uplink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Uplink {
    /// Starts the uplink over the transport `control_plane` names. Needs a tokio runtime.
    pub fn start<C: Containment + Send + 'static>(cfg: Config, contain: Arc<Mutex<C>>) -> Self {
        let addr = cfg.control_plane.clone();
        if addr.starts_with("wss://") {
            let mut ws = Ws::new(addr, cfg.licence_key.clone(), cfg.vm_id());
            if let Some(tls) = &cfg.tls {
                ws.tls = tls.clone();
            }
            return Self::with_transport(cfg, ws, contain);
        }
        let addr = addr.strip_prefix("tcp://").unwrap_or(&addr).to_owned();
        Self::with_transport(cfg, Tcp(addr), contain)
    }

    pub fn with_transport<C: Containment + Send + 'static>(
        cfg: Config,
        transport: impl Transport,
        contain: Arc<Mutex<C>>,
    ) -> Self {
        let shared = Arc::new(Shared {
            vm_id: cfg.vm_id(),
            agent_version: cfg.agent_version,
            heartbeat_every: cfg.heartbeat_every,
            licence_every: cfg.licence_every,
            licence_key: cfg.licence_key,
            licence: Mutex::new(None),
            gate: Mutex::new(cfg.licence_gate),
            transitions: Mutex::new(Vec::new()),
            backoff: (cfg.backoff_min, cfg.backoff_max),
            seq: AtomicU64::new(0),
            enforcing: AtomicBool::new(false),
            protection: Mutex::new(None),
            stopping: AtomicBool::new(false),
            sensors: Mutex::new(None),
            counters: Arc::new(Counters::default()),
            started_at: now(),
            model: Mutex::new(None),
            queue: Mutex::new(OutQueue::new(cfg.queue_cap)),
            wake: Notify::new(),
            contain,
            frozen: Mutex::new(HashSet::new()),
            fp_pending: Mutex::new(HashMap::new()),
            fp_seq: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            link: watch::Sender::new((false, 0)),
            evidence: cfg.evidence,
            tls: cfg.tls,
            status_path: cfg.status_path,
        });
        let task = tokio::spawn(run(shared.clone(), transport));
        Uplink { shared, task }
    }

    pub fn vm_id(&self) -> &str {
        &self.shared.vm_id
    }

    /// The control plane's last licence answer, if any.
    pub fn licence(&self) -> Option<Licence> {
        lock(&self.shared.licence).clone()
    }

    /// The licence gate's state; `None` when the gate is off.
    pub fn licence_state(&self) -> Option<LicenceState> {
        lock(&self.shared.gate).as_ref().map(Gate::state)
    }

    /// Confirmed unlicensed: no detection, no freezing, self-protection released.
    pub fn passive(&self) -> bool {
        lock(&self.shared.gate).as_ref().is_some_and(Gate::passive)
    }

    /// Licence gate transitions since the last call, oldest first.
    pub fn take_licence_changes(&self) -> Vec<Transition> {
        std::mem::take(&mut *lock(&self.shared.transitions))
    }

    /// The incident is still held: frozen here, with no successful thaw, kill or stop_unit since.
    pub fn holds(&self, incident_id: &str) -> bool {
        lock(&self.shared.frozen).contains(incident_id)
    }

    /// Marks an incident held without freezing anything: for a hold the executor took back from
    /// a previous run at startup, so a control-plane verdict routes to it and self-protection
    /// re-asserts it, exactly as if this run had frozen it.
    pub fn mark_held(&self, incident_id: &str) {
        lock(&self.shared.frozen).insert(incident_id.to_owned());
    }

    pub fn set_enforcing(&self, on: bool) {
        self.shared.enforcing.store(on, Ordering::Relaxed);
    }

    /// What the next heartbeats report as the daemon's self-protection.
    pub fn set_protection(&self, p: Protection) {
        *lock(&self.shared.protection) = Some(p);
    }

    /// Sends a last heartbeat marked `stopping` and waits up to `within` for everything queued
    /// to be written, so the control plane can tell an orderly stop from a lost link.
    pub async fn goodbye(&self, within: Duration) {
        self.shared.stopping.store(true, Ordering::Relaxed);
        self.shared.enqueue(heartbeat(&self.shared));
        let deadline = tokio::time::Instant::now() + within;
        while lock(&self.shared.queue).len() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Reported in every heartbeat from now on.
    pub fn set_sensors(&self, sensors: Sensors) {
        *lock(&self.shared.sensors) = Some(sensors);
    }

    /// The counters every heartbeat reports; the daemon bumps them.
    pub fn counters(&self) -> Arc<Counters> {
        self.shared.counters.clone()
    }

    /// The model deciding candidates, reported in every heartbeat from now on.
    pub fn set_model(&self, model: impl Into<String>) {
        *lock(&self.shared.model) = Some(model.into());
    }

    /// Queues an event; it is sent now or after the next reconnect.
    pub fn send_event(&self, event: NyrenEvent) {
        self.shared.enqueue(Up::event(&self.shared.vm_id, event));
    }

    /// Starts a false-positive check for the incident: the first attempt is queued behind
    /// everything queued before it (its `anomaly_detected`) when connected, else it goes when
    /// the link is back. [`FpPending::wait`] runs the attempts.
    pub fn fp_request(&self, incident_id: &str, context: serde_json::Value) -> FpPending {
        let n = self.shared.fp_seq.fetch_add(1, Ordering::Relaxed);
        let check_id = format!("fp-{incident_id}-{n}");
        let (tx, rx) = mpsc::unbounded_channel();
        lock(&self.shared.fp_pending).insert(check_id.clone(), (incident_id.to_owned(), tx));
        let mut p = FpPending {
            shared: self.shared.clone(),
            check_id,
            incident_id: incident_id.to_owned(),
            context,
            rx,
            sent: 0,
            sent_on: None,
            gateway: None,
        };
        let link = *self.shared.link.borrow();
        if link.0 {
            p.send(link.1);
        }
        p
    }

    /// The same check, posted to the LLM gateway (`<gateway>/v1/fp-check`) with the licence key
    /// instead of going through the control plane; [`FpPending::wait`] runs the attempts.
    pub fn fp_request_gateway(
        &self,
        gateway: &str,
        incident_id: &str,
        context: serde_json::Value,
    ) -> FpPending {
        let n = self.shared.fp_seq.fetch_add(1, Ordering::Relaxed);
        let (_, rx) = mpsc::unbounded_channel();
        FpPending {
            shared: self.shared.clone(),
            check_id: format!("fp-{incident_id}-{n}"),
            incident_id: incident_id.to_owned(),
            context,
            rx,
            sent: 0,
            sent_on: None,
            gateway: Some(format!("{}/v1/fp-check", gateway.trim_end_matches('/'))),
        }
    }

    /// The daemon's own thaw of an incident it froze (its false-positive check).
    pub async fn thaw(&self, incident_id: &str) -> Result<String, String> {
        if !self.holds(incident_id) {
            return Err("not held".into());
        }
        let contain = self.shared.contain.clone();
        let inc = incident_id.to_owned();
        let res =
            tokio::task::spawn_blocking(move || lock(&contain).act(&inc, Verdict::Thaw, None))
                .await
                .unwrap_or_else(|e| Err(format!("containment failed: {e}")));
        if res.is_ok() {
            lock(&self.shared.frozen).remove(incident_id);
        }
        res
    }

    /// The local detection path's freeze. Nothing decoded from the network reaches it.
    pub async fn freeze(&self, incident_id: &str, target: Target) -> Result<String, String> {
        let contain = self.shared.contain.clone();
        let inc = incident_id.to_owned();
        let res = tokio::task::spawn_blocking(move || lock(&contain).freeze(&inc, &target))
            .await
            .unwrap_or_else(|e| Err(format!("containment failed: {e}")));
        if res.is_ok() {
            lock(&self.shared.frozen).insert(incident_id.to_owned());
        }
        res
    }
}

/// How a check is retried: up to `attempts` sends within `budget`, each waiting up to
/// `timeout`, `backoff` between them; a reconnect resends at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FpRetry {
    pub attempts: u32,
    pub budget: Duration,
    pub timeout: Duration,
    pub backoff: Duration,
}

impl Default for FpRetry {
    fn default() -> Self {
        FpRetry {
            attempts: 3,
            budget: Duration::from_secs(25),
            timeout: Duration::from_secs(8),
            backoff: Duration::from_millis(500),
        }
    }
}

/// A check on its way; [`FpPending::wait`] for the answer.
pub struct FpPending {
    shared: Arc<Shared>,
    check_id: String,
    incident_id: String,
    context: serde_json::Value,
    rx: mpsc::UnboundedReceiver<FpVerdict>,
    sent: u32,
    /// The connection the last attempt went out on.
    sent_on: Option<u64>,
    /// `Some(url)`: each attempt is posted there instead of going over the uplink.
    gateway: Option<String>,
}

impl Drop for FpPending {
    fn drop(&mut self) {
        lock(&self.shared.fp_pending).remove(&self.check_id);
    }
}

impl FpPending {
    pub fn check_id(&self) -> &str {
        &self.check_id
    }

    fn message(&self) -> Up {
        Up::FpCheck(FpCheck {
            v: V1,
            vm_id: self.shared.vm_id.clone(),
            check_id: self.check_id.clone(),
            incident_id: self.incident_id.clone(),
            attempt: (self.sent > 1).then_some(self.sent),
            context: self.context.clone(),
        })
    }

    /// The uplink's retries over HTTPS: an answer carrying `error`, a failed or timed-out
    /// post are retried after the backoff while attempts and budget last.
    async fn wait_gateway(mut self, url: &str, retry: FpRetry) -> (Result<FpVerdict, String>, u32) {
        let deadline = tokio::time::Instant::now() + retry.budget;
        let tls = self.shared.tls.clone().unwrap_or_else(tls_config);
        let mut last = "no attempt".to_owned();
        while self.sent < retry.attempts && tokio::time::Instant::now() < deadline {
            if self.sent > 0 {
                let backoff = (tokio::time::Instant::now() + retry.backoff).min(deadline);
                tokio::time::sleep_until(backoff).await;
            }
            self.sent += 1;
            let mut body = encode_line(&self.message());
            body.pop();
            let until = (tokio::time::Instant::now() + retry.timeout).min(deadline);
            let post =
                https::post_json(tls.clone(), url, self.shared.licence_key.as_deref(), &body);
            let answer = match tokio::time::timeout_at(until, post).await {
                Err(_) => Err("timeout".to_owned()),
                Ok(Err(e)) => Err(e),
                Ok(Ok((status, answer))) => match decode_line::<Down>(&answer) {
                    Ok(Down::FpVerdict(v))
                        if v.check_id == self.check_id && v.incident_id == self.incident_id =>
                    {
                        Ok(v)
                    }
                    Ok(_) => Err(format!("gateway {status}: not this check's fp_verdict")),
                    Err(e) => Err(format!("gateway {status}: {e}")),
                },
            };
            match answer {
                Ok(v) if v.error.is_none() => return (Ok(v), self.sent),
                Ok(v) => last = format!("error: {}", v.error.unwrap_or_default()),
                Err(e) => last = e,
            }
        }
        (Err(last), self.sent)
    }

    fn send(&mut self, conn: u64) {
        self.sent += 1;
        self.sent_on = Some(conn);
        self.shared.enqueue(self.message());
    }

    /// The first answer that is a verdict or a refusal, and how many attempts were sent. An
    /// answer carrying `error`, no answer within an attempt's timeout, and a dropped link are
    /// retried while attempts and budget last; then `Err` with the last failure. A late answer
    /// to an earlier attempt counts; one after the waiter ended is dropped.
    pub async fn wait(mut self, retry: FpRetry) -> (Result<FpVerdict, String>, u32) {
        if let Some(url) = self.gateway.take() {
            return self.wait_gateway(&url, retry).await;
        }
        let deadline = tokio::time::Instant::now() + retry.budget;
        let mut link = self.shared.link.subscribe();
        let mut last = "link down".to_owned();
        loop {
            // Waiting on the attempt in flight (if any): answer, timeout, or the link drops.
            if self.sent_on.is_some() {
                let until = (tokio::time::Instant::now() + retry.timeout).min(deadline);
                let on = self.sent_on;
                tokio::select! {
                    v = self.rx.recv() => match v {
                        Some(v) if v.error.is_none() => return (Ok(v), self.sent),
                        Some(v) => last = format!("error: {}", v.error.unwrap_or_default()),
                        None => return (Err("closed".into()), self.sent),
                    },
                    _ = tokio::time::sleep_until(until) => last = "timeout".into(),
                    _ = link.wait_for(|l| !l.0 || Some(l.1) != on) => last = "link down".into(),
                }
                self.sent_on = None;
            }
            if self.sent >= retry.attempts || tokio::time::Instant::now() >= deadline {
                return (Err(last), self.sent);
            }
            // Between attempts: resend after the backoff when connected, at once on a reconnect.
            let backoff = (tokio::time::Instant::now() + retry.backoff).min(deadline);
            let prev = self.shared.link.borrow().1;
            let next = loop {
                let l = *link.borrow_and_update();
                if l.0 && (l.1 != prev || tokio::time::Instant::now() >= backoff) {
                    break Some(l.1);
                }
                let wake = if tokio::time::Instant::now() < backoff {
                    backoff
                } else {
                    deadline
                };
                if tokio::time::Instant::now() >= deadline {
                    break None;
                }
                tokio::select! {
                    v = self.rx.recv() => match v {
                        Some(v) if v.error.is_none() => return (Ok(v), self.sent),
                        Some(v) => last = format!("error: {}", v.error.unwrap_or_default()),
                        None => return (Err("closed".into()), self.sent),
                    },
                    _ = tokio::time::sleep_until(wake) => {}
                    r = link.changed() => if r.is_err() { break None },
                }
            };
            match next {
                Some(conn) => self.send(conn),
                None => return (Err(last), self.sent),
            }
        }
    }
}

async fn run(shared: Arc<Shared>, transport: impl Transport) {
    let (min, max) = shared.backoff;
    let mut backoff = min;
    let mut report = Report::new(shared.status_path.clone());
    loop {
        match transport.connect().await {
            Ok(conn) => {
                backoff = min;
                report.connected();
                let e = session(&shared, conn).await;
                report.disconnected(&e);
            }
            Err(e) => report.failed(&e),
        }
        tokio::time::sleep(jitter(backoff)).await;
        backoff = (backoff * 2).min(max);
    }
}

/// Where nyrend writes how its last connect went (see [`Config::status_path`]); the installer
/// reads it to tell an accepted machine from a refused one.
pub const STATUS_PATH: &str = "/run/nyren/uplink-status";

const UNREACHABLE: &str = "cannot reach the control plane (network, DNS, TLS or proxy)";

/// A repeated connect failure or disconnect is logged at most this often; a new kind at once.
const REPEAT_EVERY: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Link {
    Accepted,
    /// 401, 403, 409 and other answers about this machine or its key.
    Refused(u16),
    /// No answer, or a passing one (429, 5xx): the daemon retries. The status, if any.
    Failed(u16),
}

/// The journal lines and the status file for the connect loop.
struct Report {
    path: Option<PathBuf>,
    /// The state of the last connect, and the one the status file holds now.
    last: Option<Link>,
    written: Option<Link>,
    /// The last failure, so a link that flaps between accepted and refused stays rate-limited.
    failure_kind: Option<Link>,
    failure: Quiet,
    recovered: Quiet,
    drop: Quiet,
}

/// Rate-limits one kind of line: the first at once, then at most every [`REPEAT_EVERY`].
#[derive(Default)]
struct Quiet {
    said: Option<std::time::Instant>,
    held: u32,
}

impl Quiet {
    fn due(&mut self, fresh: bool) -> Option<u32> {
        self.due_at(std::time::Instant::now(), fresh)
    }

    /// `Some(n)` when a line is due, with how many were held back since the last one.
    fn due_at(&mut self, now: std::time::Instant, fresh: bool) -> Option<u32> {
        if fresh || self.said.is_none_or(|t| now - t >= REPEAT_EVERY) {
            self.said = Some(now);
            Some(std::mem::take(&mut self.held))
        } else {
            self.held += 1;
            None
        }
    }
}

fn since(held: u32) -> String {
    match held {
        0 => String::new(),
        n => format!(" ({n} more since the last report)"),
    }
}

impl Report {
    fn new(path: Option<PathBuf>) -> Self {
        Report {
            path,
            last: None,
            written: None,
            failure_kind: None,
            failure: Quiet::default(),
            recovered: Quiet::default(),
            drop: Quiet::default(),
        }
    }

    fn connected(&mut self) {
        if self.last.as_ref().is_some_and(|l| *l != Link::Accepted)
            && let Some(n) = self.recovered.due(false)
        {
            warn!("control plane accepted the connection{}", since(n));
        }
        self.set(Link::Accepted, "-");
    }

    fn disconnected(&mut self, e: &io::Error) {
        if let Some(n) = self.drop.due(false) {
            warn!("disconnected from the control plane: {e}{}", since(n));
        }
    }

    fn failed(&mut self, e: &io::Error) {
        let refused = e
            .get_ref()
            .and_then(|e| e.downcast_ref::<Refused>())
            .copied();
        let link = match refused {
            Some(r) if r.status == 429 || r.status >= 500 => Link::Failed(r.status),
            Some(r) => Link::Refused(r.status),
            None => Link::Failed(0),
        };
        let fresh = self.failure_kind.as_ref() != Some(&link);
        if let Some(n) = self.failure.due(fresh) {
            match refused {
                Some(r) => warn!("control plane refused the connection: {r}{}", since(n)),
                None => warn!("cannot reach the control plane: {e}{}", since(n)),
            }
        }
        let why = match refused {
            Some(r) => r.to_string(),
            None => UNREACHABLE.to_owned(),
        };
        self.failure_kind = Some(link.clone());
        self.set(link, &why);
    }

    /// Rewrites the status file when it does not hold `link` yet; a failed write is retried at
    /// the next connect.
    fn set(&mut self, link: Link, why: &str) {
        self.last = Some(link.clone());
        if self.written.as_ref() == Some(&link) {
            return;
        }
        let Some(path) = &self.path else { return };
        let (state, status) = match link {
            Link::Accepted => ("accepted", 0),
            Link::Refused(s) => ("refused", s),
            Link::Failed(s) => ("failed", s),
        };
        let line = format!("{} {state} {status} {why}\n", std::process::id());
        match write_status(path, &line) {
            Ok(()) => self.written = Some(link),
            Err(e) => {
                self.written = None;
                debug!("uplink status {}: {e}", path.display());
            }
        }
    }
}

/// Atomically: a reader sees the old line or the new one. The directory is 0755, the file 0644.
fn write_status(path: &std::path::Path, line: &str) -> io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(dir) = path.parent() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        b.mode(0o755);
        b.create(dir)?;
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    o.mode(0o644);
    o.open(&tmp)?.write_all(line.as_bytes())?;
    std::fs::rename(&tmp, path)
}

/// Uniform in `[d/2, d]`, so daemons cut off together do not come back together.
fn jitter(d: Duration) -> Duration {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    );
    let f = (h.finish() >> 11) as f64 / (1u64 << 53) as f64;
    d.mul_f64(0.5 + 0.5 * f)
}

async fn session(shared: &Arc<Shared>, conn: Box<dyn Conn>) -> io::Error {
    shared.connected.store(true, Ordering::Relaxed);
    shared.link.send_modify(|l| *l = (true, l.1 + 1));
    let e = session_inner(shared, conn).await;
    shared.connected.store(false, Ordering::Relaxed);
    // Checks in flight get no answer on this connection: their waiters retry or give up now.
    shared.link.send_modify(|l| l.0 = false);
    e
}

async fn session_inner(shared: &Arc<Shared>, conn: Box<dyn Conn>) -> io::Error {
    let (r, mut w) = tokio::io::split(conn);
    let (tx, mut lines) = mpsc::channel(64);
    let mut reader = tokio::spawn(read_lines(r, tx));
    let mut hb = tokio::time::interval(shared.heartbeat_every);
    hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut lic = tokio::time::interval(shared.licence_every);
    lic.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let err = loop {
        let flushed = async {
            loop {
                let Some(m) = lock(&shared.queue).pop() else {
                    return Ok(());
                };
                if let Err(e) = w.write_all(&encode_line(&m)).await {
                    lock(&shared.queue).unpop(m);
                    return Err(e);
                }
            }
        };
        if let Err(e) = flushed.await {
            break e;
        }
        tokio::select! {
            _ = hb.tick() => {
                let hb = heartbeat(shared);
                if let Err(e) = w.write_all(&encode_line(&hb)).await {
                    break e;
                }
            }
            _ = lic.tick() => {
                let req = Up::licence_request(&shared.vm_id, shared.licence_key.clone());
                if let Err(e) = w.write_all(&encode_line(&req)).await {
                    break e;
                }
            }
            _ = shared.wake.notified() => {}
            line = lines.recv() => match line {
                Some(line) => on_line(shared, &line),
                None => break (&mut reader).await.unwrap_or_else(|e| Err(io::Error::other(e))).err()
                    .unwrap_or_else(|| io::ErrorKind::UnexpectedEof.into()),
            },
        }
    };
    reader.abort();
    err
}

fn heartbeat(shared: &Shared) -> Up {
    let mut hb = Up::heartbeat(
        &shared.vm_id,
        shared.seq.fetch_add(1, Ordering::Relaxed),
        now(),
        &shared.agent_version,
        shared.enforcing.load(Ordering::Relaxed),
        lock(&shared.frozen).len() as u32,
    );
    if let Up::Heartbeat(h) = &mut hb {
        h.licence_state = lock(&shared.gate).as_ref().map(Gate::state);
        h.protection = *lock(&shared.protection);
        h.stopping = shared.stopping.load(Ordering::Relaxed);
        h.sensors = *lock(&shared.sensors);
        h.counters = Some(nyren_proto::Counters {
            started_at: shared.started_at.clone(),
            events_watched: shared.counters.events_watched.load(Ordering::Relaxed),
            candidates_scanned: shared.counters.candidates_scanned.load(Ordering::Relaxed),
        });
        h.model = lock(&shared.model).clone();
    }
    hb
}

pub fn state_name(s: LicenceState) -> &'static str {
    match s {
        LicenceState::Valid => "valid",
        LicenceState::Grace => "grace",
        LicenceState::Unlicensed => "unlicensed",
    }
}

fn now() -> String {
    humantime::format_rfc3339_millis(SystemTime::now()).to_string()
}

/// Sends each line to `tx`; lines over `MAX_LINE_BYTES` are skipped. Returns on EOF.
async fn read_lines(r: impl AsyncRead + Unpin, tx: mpsc::Sender<Vec<u8>>) -> io::Result<()> {
    let max = nyren_proto::MAX_LINE_BYTES as u64;
    let mut r = BufReader::new(r);
    let mut skipping = false;
    loop {
        let mut buf = Vec::new();
        if (&mut r).take(max).read_until(b'\n', &mut buf).await? == 0 {
            return Ok(());
        }
        let complete = buf.last() == Some(&b'\n');
        if skipping || !complete && buf.len() as u64 >= max {
            if skipping && complete {
                warn!("dropped an oversized line from the control plane");
            }
            skipping = !complete;
            continue;
        }
        if tx.send(buf).await.is_err() {
            return Ok(());
        }
    }
}

fn on_line(shared: &Arc<Shared>, line: &[u8]) {
    match decode_line::<Down>(line) {
        Ok(Down::Licence(l)) => {
            // Printed, not traced: nyrend's subscriber keeps only warnings and errors.
            eprintln!(
                "nyrend: licence valid={} grace={} detail={}",
                l.valid, l.grace, l.detail
            );
            if let Some(gate) = lock(&shared.gate).as_mut()
                && let Some(t) = gate.answer(&l, licence::unix_now())
            {
                eprintln!(
                    "nyrend: licence state {} -> {}: {}",
                    state_name(t.from),
                    state_name(t.to),
                    t.reason
                );
                lock(&shared.transitions).push(t);
            }
            *lock(&shared.licence) = Some(l);
        }
        // Only an answer to a check we sent, for the same incident; anything else is dropped.
        Ok(Down::FpVerdict(v)) => {
            let pending = lock(&shared.fp_pending);
            match pending.get(&v.check_id) {
                Some((inc, tx)) if *inc == v.incident_id => {
                    let _ = tx.send(v);
                }
                _ => warn!("dropped an fp_verdict for no pending check"),
            }
        }
        Ok(Down::Command(c)) => {
            let shared = shared.clone();
            tokio::spawn(async move {
                let verdict = match c.action {
                    CommandAction::Thaw => Verdict::Thaw,
                    CommandAction::Kill => Verdict::Kill,
                    CommandAction::StopUnit => Verdict::StopUnit,
                };
                let contain = shared.contain.clone();
                let inc = c.incident_id.clone();
                let res =
                    tokio::task::spawn_blocking(move || lock(&contain).act(&inc, verdict, None))
                        .await
                        .unwrap_or_else(|e| Err(format!("containment failed: {e}")));
                // Done, or containment no longer holds it (target gone, never frozen there).
                if res.as_ref().map_or_else(
                    |e| e.contains("not frozen by us") || e.contains("is gone"),
                    |_| true,
                ) {
                    lock(&shared.frozen).remove(&c.incident_id);
                }
                let (ok, detail) = match res {
                    Ok(d) => (true, d),
                    Err(d) => (false, d),
                };
                shared.enqueue(Up::reply(&shared.vm_id, c.command_id, ok, detail));
            });
        }
        Ok(Down::EvidenceRequest(r)) => {
            let shared = shared.clone();
            tokio::spawn(async move {
                let ev = shared.evidence.clone();
                let (inc, q) = (r.incident_id.clone(), r.query);
                let mut answer = match ev {
                    Some(ev) => tokio::task::spawn_blocking(move || ev.query(&inc, &q))
                        .await
                        .unwrap_or_else(|e| refused(&r.incident_id, ErrorCode::Io, e.to_string())),
                    None => refused(
                        &r.incident_id,
                        ErrorCode::Off,
                        "this daemon answers no evidence requests".into(),
                    ),
                };
                answer.vm_id = shared.vm_id.clone();
                answer.command_id = r.command_id;
                shared.enqueue(Up::Evidence(answer));
            });
        }
        Ok(Down::IncidentClosed(c)) => {
            let shared = shared.clone();
            tokio::spawn(async move {
                let res = match shared.evidence.clone() {
                    Some(ev) => {
                        let inc = c.incident_id.clone();
                        tokio::task::spawn_blocking(move || ev.close(&inc))
                            .await
                            .unwrap_or_else(|e| Err(e.to_string()))
                    }
                    None => Ok("no incident store on this daemon".into()),
                };
                let (ok, detail) = match res {
                    Ok(d) => (true, d),
                    Err(d) => (false, d),
                };
                shared.enqueue(Up::reply(&shared.vm_id, c.command_id, ok, detail));
            });
        }
        Err(e) => {
            let id = serde_json::from_slice::<serde_json::Value>(line)
                .ok()
                .and_then(|v| v.get("command_id")?.as_str().map(str::to_owned));
            match id {
                Some(id) => {
                    let mut detail = format!("rejected: {e}");
                    if detail.len() > 200 {
                        let mut end = 200;
                        while !detail.is_char_boundary(end) {
                            end -= 1;
                        }
                        detail.truncate(end);
                    }
                    shared.enqueue(Up::reply(&shared.vm_id, id, false, detail));
                }
                None => warn!("dropped an undecodable line from the control plane"),
            }
        }
    }
}

fn refused(incident_id: &str, code: ErrorCode, detail: String) -> Evidence {
    Evidence {
        v: V1,
        vm_id: String::new(),
        command_id: String::new(),
        incident_id: incident_id.to_owned(),
        ok: false,
        result: None,
        error: Some(EvidenceError { code, detail }),
        truncated: false,
        redactions: 0,
        budget: Budget::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repeated_line_is_held_back_until_the_interval_or_a_new_kind() {
        let t = std::time::Instant::now();
        let mut q = Quiet::default();
        assert_eq!(q.due_at(t, false), Some(0));
        assert_eq!(q.due_at(t + Duration::from_secs(10), false), None);
        assert_eq!(q.due_at(t + Duration::from_secs(20), false), None);
        assert_eq!(q.due_at(t + REPEAT_EVERY, false), Some(2));
        assert_eq!(q.due_at(t + REPEAT_EVERY, true), Some(0));
    }

    fn refused(status: u16) -> io::Error {
        io::Error::other(Refused { status })
    }

    #[test]
    fn a_link_flapping_between_accepted_and_refused_stays_rate_limited() {
        let mut r = Report::new(None);
        r.failed(&refused(409));
        assert_eq!(r.failure.held, 0);
        for _ in 0..5 {
            r.connected();
            r.failed(&refused(409));
        }
        assert_eq!(r.failure.held, 5);
        assert_eq!(r.recovered.held, 4);
        r.failed(&refused(401));
        assert_eq!(r.failure.held, 0, "a new kind is logged at once");
    }

    #[test]
    fn a_failed_status_write_is_retried_at_the_next_connect() {
        let dir = std::env::temp_dir().join(format!("nyren-status-retry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("uplink-status");
        let mut r = Report::new(Some(path.clone()));
        r.failed(&refused(403));
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains(" refused 403 ")
        );
        // The directory turns into a file: the next write fails.
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, "").unwrap();
        r.connected();
        assert_eq!(r.written, None);
        std::fs::remove_file(&dir).unwrap();
        r.connected();
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains(" accepted 0 -")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
