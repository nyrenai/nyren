//! Containment executor for nyren.
//!
//! The VM's own detector (eBPF + SLM) calls [`Contain::freeze`] the moment it flags an
//! intrusion. A remote LLM then triages, and its verdict (thaw | kill | stop_unit) arrives
//! through [`Contain::act`], keyed by incident. With no verdict the target stays frozen:
//! nothing here ever auto-thaws.
//!
//! The verdict path is prompt-injectable and incident data is attacker-controlled, so every
//! input is hostile. Each one is validated before any syscall, file write or spawn, a verdict
//! can only act on what this VM froze itself, and hostile values echoed in a message are
//! truncated and quoted.
//!
//! stop_unit runs cgroup.kill, then thaws the cgroup if we froze it, then `systemctl stop`,
//! re-freezing if that fails. Killing first matters: systemctl's SIGTERM comes with a SIGCONT
//! that would otherwise resume the attacker for up to TimeoutStopSec.
//!
//! `freeze` and `act` block (stop_unit waits up to 10 s on systemctl), so async callers should
//! run them in `spawn_blocking`. They take `&mut self`: one caller at a time.

mod state;
#[cfg(test)]
mod tests;

use state::Record;

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// A core service, never touched: these keep the remote agent's way in (ssh, tailscale, the
/// Boat agent), the bus and nyren itself alive. journald: freezing it stalls every stdout
/// writer, nyrend included; resolved, networkd and NetworkManager: the uplink (DHCP, the
/// tailnet) needs them, and nothing auto-thaws. A name or comm alone is spoofable, so each
/// entry is pinned to the binaries the service really runs: no exes means name only.
struct Core {
    /// Unit names after [`base_name`] (`sshd@3.service` is `sshd`, `init.scope` is `init`).
    /// Exact on purpose: a prefix (`systemd*`) would also protect an attacker's own look-alike
    /// unit such as `systemd-netcheck.service`, which must stay freezable.
    names: &'static [&'static str],
    /// Comms as the kernel stores them, cut at 15 bytes (`systemd-journald` is
    /// `systemd-journal`). Exact, so `nyren-x` or `sshd-x` is frozen.
    comms: &'static [&'static str],
    /// The service's real binaries, matched by (dev, inode) under [`Config::root`]. Elsewhere
    /// (NixOS's /nix/store) a genuine service is told apart by its packaged unit file.
    exes: &'static [&'static str],
}

/// boat.dev's agent server and process logger.
const BOAT_AGENT_EXES: &[&str] = &[
    "/opt/ascii-agent/ascii-agents-server",
    "/usr/local/bin/ascii-proclog",
];
/// Boat's lazy restore renames files from under running processes to this dir. Exact: only
/// `retired/` is root-owned (`/var/lib/ascii-lazy/real/` is user-writable).
const LAZY_RETIRED: &str = "/var/lib/ascii-lazy/retired";

const CORE: &[Core] = &[
    Core {
        names: &["ssh", "sshd"],
        comms: &["sshd", "sshd-session"],
        exes: &["/usr/sbin/sshd", "/usr/lib/openssh/sshd-session"],
    },
    Core {
        names: &["dbus", "dbus-broker"],
        comms: &["dbus-daemon", "dbus-broker", "dbus-broker-lau"],
        exes: &[
            "/usr/bin/dbus-daemon",
            "/usr/bin/dbus-broker",
            "/usr/bin/dbus-broker-launch",
        ],
    },
    Core {
        names: &["tailscaled"],
        comms: &["tailscaled"],
        // /usr/local: Tailscale's static tarball, whose unit file an admin puts in /etc.
        exes: &[
            "/usr/sbin/tailscaled",
            "/usr/local/bin/tailscaled",
            "/usr/local/sbin/tailscaled",
        ],
    },
    Core {
        names: &["nyrend"],
        comms: &["nyrend"],
        exes: &["/usr/local/bin/nyrend"],
    },
    // boat.dev's command agent. Its supervisor is a bash script, never pinned (its cgroup
    // covers it): the unit counts as genuine while its server or its process logger runs.
    Core {
        names: &["ascii-agent"],
        comms: &["ascii-agents-se", "ascii-proclog"],
        exes: BOAT_AGENT_EXES,
    },
    // socat is generic, so not shielded by comm.
    Core {
        names: &["ascii-agent-v6-proxy"],
        comms: &[],
        exes: &["/usr/bin/socat1", "/usr/bin/socat"],
    },
    // `systemd` also covers user managers.
    Core {
        names: &["init"],
        comms: &["init", "systemd"],
        exes: &["/usr/lib/systemd/systemd"],
    },
    Core {
        names: &["systemd-journald"],
        comms: &["systemd-journal"],
        exes: &["/usr/lib/systemd/systemd-journald"],
    },
    Core {
        names: &["systemd-logind"],
        comms: &["systemd-logind"],
        exes: &["/usr/lib/systemd/systemd-logind"],
    },
    Core {
        names: &["systemd-resolved"],
        comms: &["systemd-resolve"],
        exes: &["/usr/lib/systemd/systemd-resolved"],
    },
    Core {
        names: &["systemd-networkd"],
        comms: &["systemd-network"],
        exes: &["/usr/lib/systemd/systemd-networkd"],
    },
    // Recent systemd links udevd to udevadm, and /proc/<pid>/exe shows the resolved file.
    Core {
        names: &["systemd-udevd"],
        comms: &["systemd-udevd"],
        exes: &["/usr/lib/systemd/systemd-udevd", "/usr/bin/udevadm"],
    },
    Core {
        names: &["systemd-timesyncd"],
        comms: &["systemd-timesyn"],
        exes: &["/usr/lib/systemd/systemd-timesyncd"],
    },
    Core {
        names: &["NetworkManager"],
        comms: &["NetworkManager"],
        exes: &["/usr/sbin/NetworkManager"],
    },
    // The container runtime: freezing either daemon stops every container, and a frozen
    // containerd hangs runc init. A container's own docker-<id>.scope stays freezable, and so
    // does runc init once inside it (it runs a sealed copy of runc, never a pin).
    Core {
        names: &["docker"],
        comms: &["dockerd"],
        exes: &["/usr/bin/dockerd"],
    },
    // Shims outlive a containerd restart. `containerd-shim` is the v1 shim's comm and
    // containerd-shim-runc-v2's cut at 15 bytes. /usr/sbin/runc: Ubuntu's runc package.
    Core {
        names: &["containerd"],
        comms: &["containerd", "containerd-shim", "runc"],
        exes: &[
            "/usr/bin/containerd",
            "/usr/bin/containerd-shim-runc-v2",
            "/usr/bin/containerd-shim",
            "/usr/bin/runc",
            "/usr/sbin/runc",
        ],
    },
];

impl Core {
    /// The process at `proc` (a `/proc/<pid>` dir whose exe link reads `link`) runs one of this
    /// service's binaries, or the entry is pinned to none. A binary is its (dev, inode): the
    /// link shows a path in the process's own mount namespace, which a container's root controls.
    /// Two path forms still count, only in our mount namespace where the path is one of ours: a
    /// package upgrade leaves running daemons on a " (deleted)" path, and Boat's lazy restore on
    /// one under [`LAZY_RETIRED`].
    fn runs(&self, cfg: &Config, proc: &Path, link: &Path) -> bool {
        let id = file_id(&proc.join("exe"));
        let pinned =
            |e: &&str| id.is_some() && file_id(&cfg.root.join(e.trim_start_matches('/'))) == id;
        if self.exes.is_empty() || self.exes.iter().any(pinned) {
            return true;
        }
        let link = link.as_os_str().as_bytes();
        let bare = match link.strip_prefix(LAZY_RETIRED.as_bytes()) {
            Some(rest) if rest.starts_with(b"/") => rest,
            _ => link,
        };
        let bare = bare.strip_suffix(b" (deleted)").unwrap_or(bare);
        // Shorter means a form was stripped: a plain path naming a pin is never genuine.
        bare.len() < link.len()
            && self.exes.iter().any(|e| e.as_bytes() == bare)
            && same_mntns(cfg, proc)
    }
}

/// The (dev, inode) `path` resolves to. stat follows `/proc/<pid>/exe` even to a deleted file.
fn file_id(path: &Path) -> Option<(u64, u64)> {
    fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// `proc` (a `/proc/<pid>` dir) shares our mount namespace. Unreadable counts as not.
/// Relies on nyrend running in the host's mount namespace (packaging/nyrend.service sets no
/// PrivateMounts=, ProtectSystem= or PrivateTmp=). If it ever gets its own, the path fallbacks
/// turn off: pid-only mode fails toward freezing, and the packaged-unit cgroup check still
/// shields core services.
fn same_mntns(cfg: &Config, proc: &Path) -> bool {
    let ours = file_id(&cfg.proc_root.join(cfg.self_pid.to_string()).join("ns/mnt"));
    ours.is_some() && file_id(&proc.join("ns/mnt")) == ours
}

/// TASK_COMM_LEN is 16 including the NUL.
const COMM_MAX: usize = 15;
const UNIT_MAX: usize = 256;
const NAME_CHARS: usize = 64;
const STDERR_CHARS: usize = 300;
/// How long a kill may take before it counts as failed.
const KILL_WAIT: Duration = Duration::from_secs(2);
/// After cgroup.kill a healthy `systemctl stop` returns in well under a second; the cap keeps
/// the single-caller executor free for the next freeze.
#[cfg(not(test))]
const STOP_WAIT: Duration = Duration::from_secs(10);
#[cfg(test)]
const STOP_WAIT: Duration = Duration::from_secs(1);

/// What to contain. Valid shapes: `{pid, comm}`, `{pid, comm, unit}` or `{unit}`, each with
/// an optional `start` if it has a pid.
/// With a unit, the unit's cgroup is frozen (the whole tree); without one, the pid gets SIGSTOP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    pub pid: Option<i32>,
    pub comm: Option<String>,
    pub unit: Option<String>,
    /// The process's start time, field 22 of `/proc/<pid>/stat` (clock ticks since boot),
    /// captured when the event was enriched: it survives exec and changes on pid reuse. In
    /// pid-only mode it replaces the comm match; unit mode ignores it (pid-in-unit plus the
    /// probe prove identity there, and the unit is what gets frozen).
    pub start: Option<u64>,
}

/// What the remote triage may do with a frozen target. Freezing is not a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Thaw,
    Kill,
    StopUnit,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub proc_root: PathBuf,
    pub cgroup_root: PathBuf,
    /// The filesystem the core services' binaries and unit files are read under.
    pub root: PathBuf,
    /// Absolute, so PATH can't hijack it.
    pub systemctl: PathBuf,
    pub self_pid: i32,
    pub parent_pid: i32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            proc_root: "/proc".into(),
            cgroup_root: "/sys/fs/cgroup".into(),
            root: "/".into(),
            systemctl: "/usr/bin/systemctl".into(),
            self_pid: std::process::id() as i32,
            parent_pid: std::os::unix::process::parent_id() as i32,
        }
    }
}

/// A refusal or failure. The message is safe to show an LLM: hostile values in it are
/// quoted and truncated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Stop,
    Cont,
    Kill,
    /// Signal 0: a liveness check that delivers nothing and fails once the process is gone.
    Probe,
}

/// pidfd syscalls, behind a trait so every refusal path is testable without Linux.
pub trait Pidfds {
    /// Owns the pidfd. Dropping it closes the fd, which never thaws anything.
    type Handle;
    fn open(&self, pid: i32) -> io::Result<Self::Handle>;
    fn send(&self, handle: &Self::Handle, sig: Signal) -> io::Result<()>;
    /// True once the process has exited (a zombie counts), false if `timeout` passed first.
    fn wait_exit(&self, handle: &Self::Handle, timeout: Duration) -> io::Result<bool>;
}

/// The real pidfd syscalls (Linux only; elsewhere every open fails).
#[derive(Debug, Default, Clone, Copy)]
pub struct SysPidfds;

#[cfg(target_os = "linux")]
impl Pidfds for SysPidfds {
    type Handle = std::os::fd::OwnedFd;

    fn open(&self, pid: i32) -> io::Result<Self::Handle> {
        use std::os::fd::{FromRawFd, RawFd};
        // SAFETY: pidfd_open(pid_t, unsigned flags) only returns a new fd or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a fresh descriptor (O_CLOEXEC) that nothing else owns.
        Ok(unsafe { Self::Handle::from_raw_fd(fd as RawFd) })
    }

    fn send(&self, fd: &Self::Handle, sig: Signal) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let sig = match sig {
            Signal::Stop => libc::SIGSTOP,
            Signal::Cont => libc::SIGCONT,
            Signal::Kill => libc::SIGKILL,
            Signal::Probe => 0,
        };
        // SAFETY: (pidfd, sig, NULL siginfo, 0 flags) is the documented kill(2)-like form.
        let r = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                sig,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn wait_exit(&self, fd: &Self::Handle, timeout: Duration) -> io::Result<bool> {
        use std::os::fd::AsRawFd;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let ms = i32::try_from(left.as_millis()).unwrap_or(i32::MAX);
            let mut p = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd for the length we pass. A pidfd turns readable on exit.
            let r = unsafe { libc::poll(&mut p, 1, ms) };
            if r >= 0 {
                return Ok(r > 0);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl Pidfds for SysPidfds {
    type Handle = std::convert::Infallible;

    fn open(&self, _pid: i32) -> io::Result<Self::Handle> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported platform: pidfds need Linux",
        ))
    }

    fn send(&self, handle: &Self::Handle, _sig: Signal) -> io::Result<()> {
        match *handle {}
    }

    fn wait_exit(&self, handle: &Self::Handle, _timeout: Duration) -> io::Result<bool> {
        match *handle {}
    }
}

/// What one incident froze. A target with a unit was frozen through its cgroup, otherwise
/// by SIGSTOP; `fd` holds the verified process. `cgroup_ino` tells a restarted unit apart:
/// systemd recreates its cgroup, so a new inode is a new instance we never froze.
struct Held<H> {
    target: Target,
    fd: Option<H>,
    cgroup_ino: Option<u64>,
    /// Pid-only mode ONLY (`target.unit` is `None`): sibling processes of the same incident,
    /// absorbed by [`Contain::hold_also`] while the incident was open, each verified and
    /// SIGSTOP'd like the primary. A verdict (thaw/kill/stop_unit) and staleness cover these
    /// exactly as they cover the primary — within one run. (Like the primary, a held pid whose
    /// record is lost on a daemon restart stays SIGSTOP'd until the kernel reaps it; persisted
    /// held state / startup reconciliation is a separate, pre-existing gap.)
    /// A unit freeze leaves this empty: its cgroup already holds the whole tree.
    extra: Vec<(Target, H)>,
}

/// The start time of `pid` from `<proc_root>/<pid>/stat`, if readable. Shared identity primitive.
fn proc_start(proc_root: &Path, pid: i32) -> Option<u64> {
    fs::read(proc_root.join(pid.to_string()).join("stat"))
        .ok()
        .and_then(|s| start_time(&s))
}

/// A pre-verdict hold: a candidate SIGSTOP'd while the model judges it. The pidfd pins the
/// process, so a later SIGCONT can never land on a recycled pid. `start` is the identity we
/// stopped; `at` bounds how long it may stay held; `expire_now` forces expiry on the next tick
/// regardless of `at` (for a deferred recycled release).
struct PreHold<H> {
    fd: H,
    start: Option<u64>,
    at: Instant,
    expire_now: bool,
}

/// Outcome of a pre-verdict hold request, so the caller can report a candidate it could not hold
/// (the model still judges it; it is never silently un-tracked, and never signalled by bare pid).
#[derive(Debug, PartialEq, Eq)]
pub enum PreHoldResult {
    /// SIGSTOP sent via a pidfd; the candidate is held until a verdict or expiry.
    Held,
    /// Already held under a live pre-verdict hold (same process); deadline refreshed.
    Already,
    /// Not held: the pre-verdict hold cap is reached. Judge without holding, report.
    AtCap,
    /// Not held: `pidfd_open` failed (process gone, or fd limit). No bare-pid fallback signal.
    NoHandle,
    /// The pid was recycled before the stop: a DIFFERENT process than the one flagged was stopped.
    /// It is recorded under its own identity; the caller releases it AT ONCE through the gate
    /// (resumed immediately unless an incident holds that identity).
    Recycled,
}

/// Result of releasing a pre-verdict hold.
#[derive(Debug, PartialEq, Eq)]
pub enum Release {
    /// No hold for this pid matched the caller's identity; nothing done.
    Absent,
    /// The hold was removed without a SIGCONT (resume not allowed, or the pid was recycled).
    Dropped,
    /// The hold was removed and SIGCONT sent through its pidfd.
    Resumed,
}

/// Upper bound on concurrent pre-verdict holds, so the pidfds they pin can never grow without
/// limit. At the cap a new candidate is judged WITHOUT a hold (reported), never held without a
/// pidfd.
const MAX_PREVERDICT: usize = 4096;

/// The pre-verdict hold store: the ONE place a candidate is SIGSTOP'd / SIGCONT'd before a
/// verdict. It owns its pidfds and is meant to live behind its OWN lock, independent of the
/// executor's lock, so the hot hold/expiry path never waits behind a verdict's `systemctl` call.
///
/// It NEVER consults the executor: the caller passes `resume_allowed` (whether an incident already
/// holds the pid), computed under the executor lock. So the only lock order is
/// executor-lock-then-preverdict-lock — this type cannot reach the executor, which makes the
/// reverse order structurally impossible.
pub struct Preverdict<P: Pidfds = SysPidfds> {
    pidfds: P,
    proc_root: PathBuf,
    holds: HashMap<i32, PreHold<P::Handle>>,
}

impl Preverdict {
    pub fn new(proc_root: PathBuf) -> Self {
        Self::with_pidfds(proc_root, SysPidfds)
    }
}

impl<P: Pidfds> Preverdict<P> {
    pub fn with_pidfds(proc_root: PathBuf, pidfds: P) -> Self {
        Self {
            pidfds,
            proc_root,
            holds: HashMap::new(),
        }
    }

    fn start_of(&self, pid: i32) -> Option<u64> {
        proc_start(&self.proc_root, pid)
    }

    /// Hot path (once per candidate). Open a pidfd, SIGSTOP THROUGH it (as early as a bare-pid
    /// stop, and never resumable on a recycled pid), then read the start under the pin and record
    /// it as this hold's identity. A stale same-pid entry (a different process now) is dropped and
    /// replaced; a genuine duplicate (the SAME live process) re-asserts the stop and refreshes the
    /// deadline. At the cap or if `pidfd_open`/`SIGSTOP` fails, not held (the caller reports it;
    /// the model still judges it) — never a bare-pid stop, never a hold without a pidfd.
    ///
    /// If the pid was recycled between flagging and here (observed start != `expect_start`), the
    /// innocent reuser is stopped and RECORDED under its OWN observed identity, and `Recycled` is
    /// returned so the caller releases it AT ONCE through the gate (`release_self`) — resumed
    /// immediately if no incident holds that identity, and never while one does. The owner itself
    /// sends NO ungated SIGCONT to "undo" the stop: that could resume a process an incident or an
    /// operator had already stopped, bypassing the one resume gate.
    pub fn hold(&mut self, pid: i32, expect_start: Option<u64>) -> PreHoldResult {
        if self.holds.contains_key(&pid) {
            let recorded = self.holds[&pid].start;
            if recorded.is_some() && recorded == self.start_of(pid) {
                // The held process is still alive. Re-assert the stop and refresh the deadline
                // ONLY if this candidate is PROVABLY that same process — its known start equals
                // the recorded one. An unknown-start candidate (expect None) or a stale candidate
                // for a process that merely reused this pid must not disturb the live hold; report
                // it held and do nothing to it.
                if expect_start.is_some() && expect_start == recorded {
                    let _ = self.pidfds.send(&self.holds[&pid].fd, Signal::Stop);
                    let h = self.holds.get_mut(&pid).unwrap();
                    h.at = Instant::now();
                    // A fresh, legitimate hold of this process: clear any pending early-expiry flag
                    // (e.g. left by a deferred recycled release), so the refreshed deadline holds
                    // and the candidate is not resumed mid-judgement.
                    h.expire_now = false;
                }
                return PreHoldResult::Already;
            }
            // Stale: the process we stopped is gone and this pid is someone else now. Forget it
            // (dropping the fd closes it; it pinned the old, now-dead process).
            self.holds.remove(&pid);
        }
        if self.holds.len() >= MAX_PREVERDICT {
            return PreHoldResult::AtCap;
        }
        let Ok(fd) = self.pidfds.open(pid) else {
            return PreHoldResult::NoHandle;
        };
        if self.pidfds.send(&fd, Signal::Stop).is_err() {
            return PreHoldResult::NoHandle;
        }
        let start = self.start_of(pid);
        self.holds.insert(
            pid,
            PreHold {
                fd,
                start,
                at: Instant::now(),
                expire_now: false,
            },
        );
        // Recycled: we stopped a process that is not the flagged one. It IS recorded (so the gated
        // release can resume it through the pidfd); the caller releases it at once.
        match (expect_start, start) {
            (Some(exp), Some(got)) if exp != got => PreHoldResult::Recycled,
            _ => PreHoldResult::Held,
        }
    }

    /// Ends the hold for `pid` IF it is the one the caller made: the recorded start is KNOWN and
    /// EQUALS `expect_start`. A hold whose start is unknown (`None`) — or a verdict with an unknown
    /// `expect_start` — never matches here, so a late verdict can never release a reused pid's
    /// hold even when both starts failed to read; such holds are resumed only by expiry/shutdown
    /// (`release_self`), by their own identity. Used by the verdict paths.
    pub fn release(
        &mut self,
        pid: i32,
        expect_start: Option<u64>,
        resume_allowed: bool,
    ) -> Release {
        match self.holds.get(&pid) {
            Some(h) if h.start.is_some() && h.start == expect_start => {
                self.resume_entry(pid, resume_allowed)
            }
            _ => Release::Absent,
        }
    }

    /// Ends the hold for `pid` by its OWN identity, regardless of any candidate — for expiry and
    /// shutdown, which resume whatever hold stands on the pid (gated by `resume_allowed`).
    pub fn release_self(&mut self, pid: i32, resume_allowed: bool) -> Release {
        if self.holds.contains_key(&pid) {
            self.resume_entry(pid, resume_allowed)
        } else {
            Release::Absent
        }
    }

    /// Removes the hold and, when `resume_allowed` AND it is still the same live process, SIGCONTs
    /// through the stored pidfd (identity-safe). `Resumed` only when a SIGCONT was actually
    /// delivered, so counts never overstate resumes. Dropping the handle closes the pidfd.
    fn resume_entry(&mut self, pid: i32, resume_allowed: bool) -> Release {
        let hold = self.holds.remove(&pid).unwrap();
        let same = hold.start.is_none_or(|s| self.start_of(pid) == Some(s));
        if resume_allowed && same && self.pidfds.send(&hold.fd, Signal::Cont).is_ok() {
            Release::Resumed
        } else {
            Release::Dropped
        }
    }

    /// Pids whose hold is older than `limit` (peek only; the caller gates each against the
    /// executor, then calls [`Preverdict::release`]).
    pub fn expired(&self, limit: Duration, now: Instant) -> Vec<i32> {
        self.holds
            .iter()
            .filter(|(_, h)| h.expire_now || now.saturating_duration_since(h.at) >= limit)
            .map(|(pid, _)| *pid)
            .collect()
    }

    /// Every held pid (peek), for shutdown.
    pub fn pids(&self) -> Vec<i32> {
        self.holds.keys().copied().collect()
    }

    /// Flags the hold for `pid` so [`Preverdict::expired`] returns it on the very next tick,
    /// regardless of the configured hold window. Used when an at-once gated release could not run
    /// (the executor was busy): the hold (e.g. a recycled innocent) is then resumed by expiry as
    /// soon as the executor frees, instead of waiting out the full window.
    pub fn mark_expireable(&mut self, pid: i32) {
        if let Some(h) = self.holds.get_mut(&pid) {
            h.expire_now = true;
        }
    }
}

/// The executor: everything currently frozen, keyed by incident id.
pub struct Contain<P: Pidfds = SysPidfds> {
    cfg: Config,
    pidfds: P,
    held: HashMap<String, Held<P::Handle>>,
    /// Where the set of holds is persisted so a restarted daemon can take them back. `None`
    /// disables persistence (tests, and the SLM-only `new`/`with_pidfds` paths). When set, the
    /// file is rewritten on every change — written (and fsync'd) BEFORE a hold takes effect.
    state: Option<PathBuf>,
    /// True once a persist failed (disk full, read-only state dir): containment still happened,
    /// but the daemon reports once that holds may not survive a restart.
    persist_failed: bool,
    /// The boot id, bound into the state file so holds recorded in a previous boot (whose
    /// processes are gone and whose cgroups were recreated) are never taken back.
    boot_id: String,
    /// Records whose identity matched at startup but whose target was not yet stopped/frozen, each
    /// with its pending clock. [`Contain::retry_pending`] re-checks them every tick, adopts the
    /// moment they are held, and drops one only once it has accrued [`PENDING_WINDOW`] of time in
    /// which its stop was NOT in flight (see [`PendClock`]). Pids only — units never pend.
    pending: Vec<(Record, PendClock)>,
}

/// The pending clock for one record: `accrued` is total time the target has been observed NOT on
/// its way to stopped (pid in R/S), and `last` is the last observation. Time while the stop is in
/// flight (pid in D) does not accrue, so a pid that flaps R↔D still expires on its cumulative R/S
/// time rather than being reset each time it dips into D.
#[derive(Clone, Copy)]
struct PendClock {
    accrued: Duration,
    last: Instant,
}

/// The current boot's id (`/proc/sys/kernel/random/boot_id`), or empty when unavailable (e.g.
/// a test's fake /proc) — then the file simply carries no boot binding.
fn read_boot_id(proc_root: &Path) -> String {
    fs::read_to_string(proc_root.join("sys/kernel/random/boot_id"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// Read-only, bounded health check of a persisted state file, with none of [`Contain::restore`]'s
/// side effects. For teardown (`nyrend --release-all`) to validate BEFORE restore can move-aside or
/// rewrite a corrupt file: `Ok(Some(n))` = absent (n=0) or fully parseable with n records; the
/// count lets teardown detect a divergent SECOND read by restore (compare to [`Reconcile::records_loaded`]).
/// `Ok(None)` = present but corrupt (bad header, over the cap, an unparseable line); `Err` =
/// unreadable. A corrupt file is left untouched, so every rerun aborts identically.
pub fn state_is_clean(path: &Path) -> io::Result<Option<usize>> {
    state::state_is_clean(path)
}

/// Whether a set-aside (`*.corrupt`) state file exists in the state directory — see
/// [`state::corrupt_aside`]. Teardown (`nyrend --release-all`) refuses while one is present: a
/// prior load moved a corrupt/unknown state file aside, so holds may exist that are no longer
/// tracked, and deleting the state directory could strand them. `Ok(Some(path))` names it.
pub fn corrupt_aside(state_path: &Path) -> io::Result<Option<PathBuf>> {
    state::corrupt_aside(state_path)
}

impl Contain {
    pub fn new(cfg: Config) -> Self {
        Self::with_pidfds(cfg, SysPidfds)
    }

    /// Takes back the holds a previous run recorded in `state_path` (adopt-only, signal-free:
    /// see [`Contain::restore_with`]). For the real executor.
    pub fn restore(cfg: Config, state_path: PathBuf) -> (Self, Reconcile) {
        Self::restore_with(cfg, SysPidfds, state_path)
    }
}

/// What startup took back from the state file, for the daemon to act on and report. `readopted`
/// incidents are re-announced to the control plane; `dropped` records (target gone, reused,
/// recreated, or present but not held) and a `moved_aside` corrupt file are reported, never
/// signalled.
#[derive(Debug, Default)]
pub struct Reconcile {
    pub readopted: Vec<Readopted>,
    pub dropped: Vec<String>,
    pub moved_aside: Option<PathBuf>,
    pub dropped_lines: usize,
    /// How many records restore actually READ from the state file (`loaded.records.len()`). The
    /// teardown path compares this to the count the pre-restore validator ([`state_is_clean`]) saw,
    /// to detect a state file that changed between the two reads (a transient read error /
    /// truncation) and refuse rather than silently release a short set.
    pub records_loaded: usize,
    /// Incident ids whose holds were recorded in a PREVIOUS boot and so did not survive the
    /// reboot: not taken back (the processes are gone), reported so the control plane can mark
    /// each incident's containment lost.
    pub lost_at_reboot: Vec<String>,
    /// Incident ids (this boot) whose hold could NOT be re-established — every record for them was
    /// dropped (target gone/reused, or never reached the held state within the pending window) and
    /// none is held or still pending. Reported as `hold_lost` so a drop is never silent: the
    /// control plane learns the incident's containment is gone rather than it vanishing quietly.
    pub lost: Vec<String>,
    /// Incident ids whose PRIMARY survived (the incident is still held) but a SIBLING record was
    /// dropped — the sibling could not be re-adopted (gone/reused/never reached the held state).
    /// Reported as `hold_lost` against the still-open incident, so a lost sibling (e.g. one an
    /// admin resumed while the daemon was down) is never silently uncovered by tamper re-assert.
    pub sibling_lost: Vec<String>,
}

/// One re-adopted incident and the held target(s) taken back for it (the primary first, then
/// any absorbed siblings), so the daemon can rebuild its bookkeeping and re-announce it.
#[derive(Debug, Clone)]
pub struct Readopted {
    pub incident: String,
    pub targets: Vec<Target>,
}

/// Outcome of [`Contain::release_all`]: a human-readable line per incident/record acted on, and
/// `failed` — the incident ids that could NOT be released (a live process that could not be
/// resumed, or a target whose state could not be verified; a target found positively gone is not
/// a failure). While `failed` is non-empty the caller (uninstall) must keep the binary + state
/// and retry, never delete them with something possibly still frozen.
#[derive(Debug, Default)]
pub struct ReleaseAll {
    pub messages: Vec<String>,
    pub failed: Vec<String>,
}

/// The result of releasing one still-pending record in [`Contain::release_pending`].
enum PendingRelease {
    /// Resumed/thawed.
    Done(String),
    /// Positively gone (exited / cgroup removed): nothing to do, not a failure.
    Gone,
    /// A live target that could not be resumed, or a state that could not be verified: kept
    /// pending so a rerun retries, and counted as a failure.
    Failed(String),
}

/// Whether a record can be taken back now. `Pending` means its identity matches exactly but the
/// target is not yet in the held state, so it is re-checked each tick — never signalled either
/// way. `in_flight` is true when the stop/freeze is observably still on its way (pid in
/// uninterruptible sleep `D`; unit `cgroup.freeze` == 1 but `cgroup.events` still `frozen 0`): the
/// pending clock does NOT run then, so a slow-to-land stop is never given up on. When it is false
/// (pid running `R`/`S`; a stop that simply is not coming), the clock runs and the bounded window
/// applies.
enum Adopt<T> {
    Took(T),
    Pending { in_flight: bool },
    Drop,
}

/// How long a `Pending` record whose stop is NOT in flight is re-checked before it is given up
/// (dropped + reported). Short enough not to carry a hand-edited record for a running process
/// indefinitely; an in-flight stop (D-state / still-freezing) is not subject to it.
const PENDING_WINDOW: Duration = Duration::from_secs(30);

/// The result of trying to adopt one record: taken back under its incident, kept pending (its
/// `Record` carried so it can be retried; `in_flight` drives the clock), or dropped with a reason.
enum Outcome {
    Readopted(String),
    Pending { rec: Record, in_flight: bool },
    Dropped(String),
}

impl<P: Pidfds> Contain<P> {
    pub fn with_pidfds(cfg: Config, pidfds: P) -> Self {
        let boot_id = read_boot_id(&cfg.proc_root);
        Self {
            cfg,
            pidfds,
            held: HashMap::new(),
            state: None,
            persist_failed: false,
            boot_id,
            pending: Vec::new(),
        }
    }

    /// The holds, as records to persist: one line per unit, one per pid (primary and each
    /// absorbed sibling). Only values we control and have validated reach disk (no comm).
    fn records(&self) -> Vec<Record> {
        let mut out = Vec::new();
        for (incident, h) in &self.held {
            match (&h.target.unit, h.cgroup_ino) {
                (Some(unit), Some(cgroup_ino)) => out.push(Record::Unit {
                    incident: incident.clone(),
                    unit: unit.clone(),
                    cgroup_ino,
                }),
                _ => {
                    let mut push = |t: &Target| {
                        if let Some(pid) = t.pid {
                            out.push(Record::Pid {
                                incident: incident.clone(),
                                pid,
                                start: t.start,
                            });
                        }
                    };
                    push(&h.target);
                    for (t, _) in &h.extra {
                        push(t);
                    }
                }
            }
        }
        // Pending records are still intended holds: keep them on disk so a SECOND restart while
        // one is still pending does not lose it (the next start re-pends it).
        out.extend(self.pending.iter().map(|(r, _)| r.clone()));
        out
    }

    /// Rewrites the state file to the current holds (plus `extra`, used to record a hold BEFORE
    /// it takes effect). A write failure never fails containment: it only sets `persist_failed`
    /// and is reported once — the hold still happens, it just may not survive a restart.
    fn persist_with(&mut self, extra: &[Record]) {
        let Some(path) = self.state.clone() else {
            return;
        };
        let mut recs = self.records();
        recs.extend_from_slice(extra);
        if let Err(e) = state::save(&path, &recs, &self.boot_id)
            && !self.persist_failed
        {
            self.persist_failed = true;
            eprintln!(
                "nyrend: WARNING could not persist held state to {}: {e}; holds may not survive a restart",
                path.display()
            );
        }
    }

    fn persist(&mut self) {
        self.persist_with(&[]);
    }

    /// Whether a persist has failed since start (the daemon reports this once).
    pub fn persist_failed(&self) -> bool {
        self.persist_failed
    }

    /// Builds an executor that persists to `state_path` and takes back the holds recorded there
    /// from a previous run. ADOPT-ONLY and SIGNAL-FREE: it opens a pidfd / stats a cgroup and
    /// reclaims a record ONLY when identity is exact AND the target is held right now (a pid at
    /// the same start time and stopped; a unit at the same cgroup inode and frozen). It NEVER
    /// sends a signal and NEVER writes cgroup.freeze here, so a stale or hand-edited record can
    /// at most make the daemon take responsibility for something already stopped — never stop
    /// or resume anything. Everything else is dropped and reported; then the file is rewritten
    /// to exactly the holds taken back.
    pub fn restore_with(cfg: Config, pidfds: P, state_path: PathBuf) -> (Self, Reconcile) {
        let boot_id = read_boot_id(&cfg.proc_root);
        let mut c = Self {
            cfg,
            pidfds,
            held: HashMap::new(),
            state: Some(state_path.clone()),
            persist_failed: false,
            boot_id: boot_id.clone(),
            pending: Vec::new(),
        };
        let loaded = state::load(&state_path, &boot_id);
        let records_loaded = loaded.records.len();
        let corrupt = loaded.corrupt;
        let mut report = if loaded.from_prior_boot {
            // A previous boot's holds: the processes are gone and the cgroups were recreated, so
            // nothing is taken back — but each incident is reported as lost so the control plane
            // can mark its containment gone.
            let mut ids: Vec<String> = loaded
                .records
                .iter()
                .map(|r| r.incident().to_owned())
                .collect();
            ids.sort_unstable();
            ids.dedup();
            Reconcile {
                lost_at_reboot: ids,
                ..Default::default()
            }
        } else {
            c.reconcile_records(loaded.records, Instant::now())
        };
        report.moved_aside = loaded.moved_aside;
        report.dropped_lines = loaded.dropped_lines;
        report.records_loaded = records_loaded;
        // Rewrite the state file to the taken-back set ONLY on a PRISTINE load (no corruption AND
        // no dropped lines). Rewriting on any imperfection would clobber the on-disk file with a
        // reduced/empty set — a corrupt original `move_aside` could not rename, or a torn file with
        // a dropped record — turning it into a clean-looking file a teardown rerun would accept (the
        // R10 rerun hole). Left untouched, the imperfect file makes teardown refuse every run
        // (`state_is_clean` -> None on a bad header or any unparseable line). A non-pristine file is
        // compacted later anyway, by the next real containment `persist` (a freeze/thaw/verdict).
        if !corrupt && report.dropped_lines == 0 {
            c.persist();
        }
        (c, report)
    }

    /// Re-checks the pending records once (called each tick): adopts any now in the held state,
    /// drops+reports any past [`PENDING_WINDOW`], keeps the rest. Signal-free. Returns the delta
    /// for the daemon to act on (mark held, rebuild the incident, re-announce) and report.
    pub fn retry_pending(&mut self, now: Instant) -> Reconcile {
        if self.pending.is_empty() {
            return Reconcile::default();
        }
        let seen: Vec<String> = self
            .pending
            .iter()
            .map(|(r, _)| r.incident().to_owned())
            .collect();
        let mut readopted_ids = Vec::new();
        let mut dropped = Vec::new();
        let mut dropped_incidents = Vec::new();
        for (rec, clock) in std::mem::take(&mut self.pending) {
            let inc = rec.incident().to_owned();
            let dt = now.saturating_duration_since(clock.last);
            // Always try to adopt first, even on the expiring tick, so a target that reached the
            // held state right at the window's edge is taken back rather than dropped.
            match self.try_adopt(rec) {
                Outcome::Readopted(id) => readopted_ids.push(id),
                Outcome::Dropped(d) => {
                    dropped.push(d);
                    dropped_incidents.push(inc);
                }
                // The stop is still in flight (pid in D): the clock does NOT accrue — keep waiting
                // (advance `last` only), so a slow-to-land stop is never given up on.
                Outcome::Pending {
                    rec,
                    in_flight: true,
                } => self.pending.push((
                    rec,
                    PendClock {
                        accrued: clock.accrued,
                        last: now,
                    },
                )),
                // Not in flight (running / stop not coming): ACCRUE this interval; drop once the
                // cumulative not-in-flight time passes the window (so a pid flapping R↔D still
                // expires on its total running time, not reset each dip into D).
                Outcome::Pending {
                    rec,
                    in_flight: false,
                } => {
                    let accrued = clock.accrued + dt;
                    if accrued >= PENDING_WINDOW {
                        dropped.push(format!(
                            "incident {}: never reached the held state within {}s of running; dropped",
                            rec.incident(),
                            PENDING_WINDOW.as_secs()
                        ));
                        dropped_incidents.push(rec.incident().to_owned());
                    } else {
                        self.pending.push((rec, PendClock { accrued, last: now }));
                    }
                }
            }
        }
        let readopted = self.build_readopted(readopted_ids);
        if !readopted.is_empty() || !dropped.is_empty() {
            self.persist();
        }
        let (lost, sibling_lost) = self.classify_lost(&seen, &dropped_incidents);
        Reconcile {
            readopted,
            dropped,
            lost,
            sibling_lost,
            ..Default::default()
        }
    }

    /// Adopts each record (adopt-only, signal-free), routing a not-yet-held one to the pending
    /// set (first seen `now`) and a mismatched one to `dropped`.
    fn reconcile_records(&mut self, records: Vec<Record>, now: Instant) -> Reconcile {
        let seen: Vec<String> = records.iter().map(|r| r.incident().to_owned()).collect();
        let mut readopted_ids = Vec::new();
        let mut dropped = Vec::new();
        let mut dropped_incidents = Vec::new();
        for rec in records {
            let inc = rec.incident().to_owned();
            match self.try_adopt(rec) {
                Outcome::Readopted(id) => readopted_ids.push(id),
                Outcome::Pending { rec, .. } => self.pending.push((
                    rec,
                    PendClock {
                        accrued: Duration::ZERO,
                        last: now,
                    },
                )),
                Outcome::Dropped(d) => {
                    dropped.push(d);
                    dropped_incidents.push(inc);
                }
            }
        }
        let (lost, sibling_lost) = self.classify_lost(&seen, &dropped_incidents);
        Reconcile {
            readopted: self.build_readopted(readopted_ids),
            dropped,
            lost,
            sibling_lost,
            ..Default::default()
        }
    }

    /// Splits the reporting of dropped/unadoptable records into: `lost` — incident ids now neither
    /// held nor pending (their containment is entirely gone); and `sibling_lost` — incident ids
    /// still held (primary survived) that had a record dropped (a lost sibling). Both are reported
    /// as `hold_lost`, so no drop is ever silent — neither a whole incident nor one sibling of a
    /// surviving incident.
    fn classify_lost(
        &self,
        seen: &[String],
        dropped_incidents: &[String],
    ) -> (Vec<String>, Vec<String>) {
        let is_held = |id: &str| self.held.contains_key(id);
        let is_pending = |id: &str| self.pending.iter().any(|(r, _)| r.incident() == id);
        let mut lost: Vec<String> = seen
            .iter()
            .filter(|id| !is_held(id) && !is_pending(id))
            .cloned()
            .collect();
        lost.sort_unstable();
        lost.dedup();
        // A dropped record whose incident SURVIVES — already re-adopted (held) OR still pending
        // (its primary not yet stopped) — is a lost sibling of a surviving incident. Reporting it
        // while the incident is merely pending matters too: the primary may adopt later and the
        // incident be re-announced with no record that this sibling was lost.
        let mut sibling_lost: Vec<String> = dropped_incidents
            .iter()
            .filter(|id| is_held(id) || is_pending(id))
            .cloned()
            .collect();
        sibling_lost.sort_unstable();
        sibling_lost.dedup();
        (lost, sibling_lost)
    }

    /// One record's adoption: cross-incident dedup, then [`Contain::adopt_unit`] /
    /// [`Contain::adopt_pid`]'s three-way result reconstructed with the incident id.
    fn try_adopt(&mut self, rec: Record) -> Outcome {
        match rec {
            Record::Unit {
                incident,
                unit,
                cgroup_ino,
            } => {
                // Never overwrite an incident already taken back (it would drop a held pid's
                // fd), and never let two incidents claim the same unit.
                if self.held.contains_key(&incident)
                    || self
                        .held
                        .values()
                        .any(|h| h.target.unit.as_deref() == Some(unit.as_str()))
                {
                    return Outcome::Dropped(format!("unit {unit}: already held or duplicate"));
                }
                match self.adopt_unit(&unit, cgroup_ino) {
                    Adopt::Took(held) => {
                        self.held.insert(incident.clone(), held);
                        Outcome::Readopted(incident)
                    }
                    Adopt::Pending { in_flight } => Outcome::Pending {
                        rec: Record::Unit {
                            incident,
                            unit,
                            cgroup_ino,
                        },
                        in_flight,
                    },
                    Adopt::Drop => Outcome::Dropped(format!("unit {unit} not frozen as recorded")),
                }
            }
            Record::Pid {
                incident,
                pid,
                start,
            } => {
                // Never let two incidents own the same pid (a crafted alias).
                let held_elsewhere = self.held.iter().any(|(id, h)| {
                    id != &incident
                        && (h.target.pid == Some(pid)
                            || h.extra.iter().any(|(e, _)| e.pid == Some(pid)))
                });
                if held_elsewhere {
                    return Outcome::Dropped(format!(
                        "pid {pid}: already held under another incident"
                    ));
                }
                match self.adopt_pid(pid, start) {
                    Adopt::Took((target, fd)) => match self.held.get_mut(&incident) {
                        // A later pid line for the same incident is an absorbed sibling.
                        Some(h) if h.target.unit.is_none() => {
                            h.extra.push((target, fd));
                            Outcome::Readopted(incident)
                        }
                        Some(_) => Outcome::Dropped(format!("pid {pid}: incident holds a unit")),
                        None => {
                            self.held.insert(
                                incident.clone(),
                                Held {
                                    target,
                                    fd: Some(fd),
                                    cgroup_ino: None,
                                    extra: Vec::new(),
                                },
                            );
                            Outcome::Readopted(incident)
                        }
                    },
                    Adopt::Pending { in_flight } => Outcome::Pending {
                        rec: Record::Pid {
                            incident,
                            pid,
                            start,
                        },
                        in_flight,
                    },
                    Adopt::Drop => Outcome::Dropped(format!("pid {pid} not stopped as recorded")),
                }
            }
        }
    }

    /// The re-adopted incidents, each with its held target(s) (primary first, then absorbed
    /// siblings), for the daemon to rebuild its bookkeeping and re-announce.
    fn build_readopted(&self, mut ids: Vec<String>) -> Vec<Readopted> {
        ids.sort_unstable();
        ids.dedup();
        ids.into_iter()
            .filter_map(|incident| {
                let h = self.held.get(&incident)?;
                let mut targets = vec![h.target.clone()];
                targets.extend(h.extra.iter().map(|(t, _)| t.clone()));
                Some(Readopted { incident, targets })
            })
            .collect()
    }

    /// Adopts a frozen unit. `Drop` on POSITIVE evidence it is not ours: a malformed name, the
    /// cgroup gone or holding a different inode, or the freeze knob readable and not 1 (thawed /
    /// not ours). `Pending` only on a TRANSIENT read failure of the inode or the knob (keep +
    /// re-check, don't drop a freeze that may still be in place — the positive-evidence rule).
    /// `Took` once the knob reads 1 — the freeze knob IS the containment, so a readable "1" is
    /// adopted at once whatever `cgroup.events: frozen` reads (`frozen 0` only means the kernel has
    /// not quiesced every task yet and could stay 0 indefinitely), with a pidfd opened for a
    /// process in the cgroup (if any) so a later `kill` verdict has a handle to wait on. No write,
    /// no signal. (Matches `freeze`, which marks a unit held the moment the write of "1" succeeds,
    /// without waiting on `cgroup.events`.)
    fn adopt_unit(&self, unit: &str, cgroup_ino: u64) -> Adopt<Held<P::Handle>> {
        if check_unit(unit).is_err() || refuse_own_unit(&self.cfg, unit).is_err() {
            return Adopt::Drop;
        }
        // Positive evidence only: the recorded cgroup must still be there with the SAME inode.
        // A removed or re-created cgroup (different/absent inode) is a stop/restart — Drop. A
        // transient read failure leaves it uncertain, so stay Pending and re-check next tick
        // rather than drop (and report lost) a freeze that is in fact still in place.
        match unit_live(&self.cfg.cgroup_root, unit, Some(cgroup_ino)) {
            Live::Present => {}
            Live::Gone => return Adopt::Drop,
            Live::Uncertain => return Adopt::Pending { in_flight: true },
        }
        let knob = knob(&self.cfg.cgroup_root, unit, "cgroup.freeze");
        // cgroup.freeze == 1 IS the containment (exactly as the run-time freeze treats a
        // successful write of "1" as held — see `do_freeze`), so adopt it as HELD at once whatever
        // `cgroup.events: frozen` reads: `frozen 0` only means the kernel has not quiesced every
        // task yet (one may be in uninterruptible I/O), which could stay 0 indefinitely. So a unit
        // never pends on `frozen 0`; it pends ONLY when the knob itself cannot be read (transient),
        // handled below. cgroup.freeze == 0 means someone thawed it: drop + report (not-"1").
        match fs::read(&knob) {
            Ok(b) if b.trim_ascii() == b"1" => {}
            // Readable but not "1": someone thawed it (or it was never ours) — drop + report.
            Ok(_) => return Adopt::Drop,
            // A missing freeze knob on an existing cgroup cannot be a freeze of ours — drop.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Adopt::Drop,
            // Transient read failure: keep pending and re-check, don't drop a possible freeze.
            Err(_) => return Adopt::Pending { in_flight: true },
        }
        let dir = self.cfg.cgroup_root.join("system.slice").join(unit);
        let fd = fs::read_to_string(dir.join("cgroup.procs"))
            .ok()
            .and_then(|s| s.lines().next().and_then(|l| l.trim().parse::<i32>().ok()))
            .and_then(|pid| self.pidfds.open(pid).ok());
        Adopt::Took(Held {
            target: Target {
                pid: None,
                comm: None,
                unit: Some(unit.to_owned()),
                start: None,
            },
            fd,
            cgroup_ino: Some(cgroup_ino),
            extra: Vec::new(),
        })
    }

    /// Adopts a SIGSTOP'd pid. `Drop` when identity can't be established (no start, implausible/
    /// self/parent pid, process gone, a reused pid whose start differs, a zombie) or the process
    /// is protected. `Pending` when identity matches but it is not yet group-stopped (its SIGSTOP
    /// may still be in flight). `Took` once in state `T`. Opening the pidfd pins the process (so
    /// /proc reads are of it, not a reuse); NO signal is sent, ever. `t` (ptrace-stop) is a
    /// debugger's hold, not ours, so it never counts as stopped.
    fn adopt_pid(&self, pid: i32, start: Option<u64>) -> Adopt<(Target, P::Handle)> {
        let Some(want) = start else {
            return Adopt::Drop;
        };
        if pid <= 1 || pid == self.cfg.self_pid || pid == self.cfg.parent_pid {
            return Adopt::Drop;
        }
        // Positive evidence only (as in `liveness`): ESRCH / a missing /proc entry is the pid
        // gone (Drop); any other, transient error keeps the record pending so a flaky open or
        // /proc read at restore never drops — and reports lost — a hold that is still in place.
        let fd = match self.pidfds.open(pid) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(ESRCH) => return Adopt::Drop,
            Err(_) => return Adopt::Pending { in_flight: true },
        };
        let stat = match fs::read(self.cfg.proc_root.join(pid.to_string()).join("stat")) {
            Ok(stat) => stat,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Adopt::Drop,
            Err(_) => return Adopt::Pending { in_flight: true },
        };
        match start_time(&stat) {
            Some(got) if got == want => {}
            // A different start time is positive evidence of a reused pid — drop it.
            Some(_) => return Adopt::Drop,
            // Unparseable stat (a torn/odd read, not proof of a different pid): keep + retry.
            None => return Adopt::Pending { in_flight: true },
        }
        // The process state is the first field after the final ')'.
        let Some(state) = stat
            .get(stat.iter().rposition(|&b| b == b')').map_or(0, |i| i + 1)..)
            .and_then(|rest| rest.iter().find(|b| !b.is_ascii_whitespace()).copied())
        else {
            return Adopt::Drop;
        };
        if matches!(state, b'Z' | b'X') {
            return Adopt::Drop;
        }
        let mut comm = match fs::read(self.cfg.proc_root.join(pid.to_string()).join("comm")) {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Adopt::Drop,
            Err(_) => return Adopt::Pending { in_flight: true },
        };
        if comm.last() == Some(&b'\n') {
            comm.pop();
        }
        // Never take responsibility for a protected process (a hand-edited record could name
        // one): the same guards a fresh pid-only freeze applies. Three-valued at adopt time so a
        // TRANSIENT read of the files the check needs keeps the record Pending (retry) rather than
        // dropping a live hold — unlike the freeze path, where unreadable = protected = refuse.
        match adopt_protection(&self.cfg, pid, &comm) {
            AdoptProt::Clear => {}
            AdoptProt::Protected => return Adopt::Drop,
            AdoptProt::Uncertain => return Adopt::Pending { in_flight: true },
        }
        let target = Target {
            pid: Some(pid),
            comm: Some(String::from_utf8_lossy(&comm).into_owned()),
            unit: None,
            start: Some(want),
        };
        // `T` is a group-stop: adopt at once. `D` (uninterruptible sleep) means our SIGSTOP is
        // genuinely in flight — it cannot take effect until the task leaves D — so stay pending
        // with the clock stopped (never give up on a slow-to-land stop). Anything else (R/S/`t`)
        // is a running process whose stop is not (yet) coming: stay pending with the clock
        // running, so a hand-edited record for a running process, or one that never stops, is
        // dropped after the bounded window. Never a signal either way.
        //
        // Accepted residual: a `T` here is assumed to be our own SIGSTOP that landed. We cannot
        // prove the provenance of a stop. The one case where this adopts a stop that is NOT ours:
        // the old daemon crashed in the ~microsecond window between writing this pid's write-ahead
        // record and sending the SIGSTOP, AND an administrator independently stopped this exact
        // pid+start before adoption. A later control-plane thaw would then SIGCONT a process the
        // admin had stopped — worst case, resuming a process we ourselves had already flagged.
        match state {
            b'T' => Adopt::Took((target, fd)),
            b'D' => Adopt::Pending { in_flight: true },
            _ => Adopt::Pending { in_flight: false },
        }
    }

    /// Whether an executor incident holds `pid` on its own pid (a pid-mode SIGSTOP) as the same
    /// live process, OR a pending restart-record is waiting to re-adopt that exact process. Unit
    /// holds (a frozen cgroup) are excluded: there the freeze is the containment and a member's
    /// pre-verdict stop must still be lifted. The single resume gate.
    pub fn holds_pid(&self, pid: i32) -> bool {
        let same = |start: Option<u64>| {
            start.is_none_or(|want| proc_start(&self.cfg.proc_root, pid) == Some(want))
        };
        let held_by_incident = self
            .held
            .values()
            .filter(|h| h.cgroup_ino.is_none())
            .any(|h| {
                (h.target.pid == Some(pid) && same(h.target.start))
                    || h.extra
                        .iter()
                        .any(|(e, _)| e.pid == Some(pid) && same(e.start))
            });
        // A pending restart-record waiting to re-adopt this exact process also "holds" it: a local
        // resume must not lift a stop that reconciliation is about to take back. This closes the
        // race where an expiry tick resumed a pid before retry_pending adopted it — so tick order
        // between expiry and retry no longer matters.
        let pending_adopt = self.pending.iter().any(
            |(r, _)| matches!(r, Record::Pid { pid: p, start, .. } if *p == pid && same(*start)),
        );
        held_by_incident || pending_adopt
    }

    /// Whether the executor still holds `incident_id`. The pipeline re-checks this before it
    /// re-marks/re-opens a re-adopted incident, so a control-plane Thaw landing between adoption
    /// and that bookkeeping is not undone by a stale re-mark.
    pub fn holds_incident(&self, incident_id: &str) -> bool {
        self.held.contains_key(incident_id)
    }

    /// Tamper re-assert (owner-side): the ONLY place outside an active freeze/hold that writes a
    /// freezer knob or re-stops a pid. Each re-asserts ONLY while the executor STILL holds
    /// `incident` — checked here, in the same `&self` critical section as the write/signal (the
    /// pipeline calls these under the executor lock). So a control-plane Thaw that removed the
    /// incident is never undone by tamper re-assert. `Ok(true)` = re-asserted, `Ok(false)` = the
    /// incident is no longer held, nothing done. (cgroup inode pinning is Change D.)
    pub fn reassert_freeze(&self, incident: &str, dir: &Path) -> io::Result<bool> {
        if !self.held.contains_key(incident) {
            return Ok(false);
        }
        write_knob(&dir.join("cgroup.freeze"), b"1").map(|()| true)
    }

    pub fn reassert_move(&self, incident: &str, dir: &Path, pid: i32) -> io::Result<bool> {
        if !self.held.contains_key(incident) {
            return Ok(false);
        }
        write_knob(&dir.join("cgroup.procs"), pid.to_string().as_bytes()).map(|()| true)
    }

    pub fn reassert_stop(&self, incident: &str, pid: i32) -> io::Result<bool> {
        if !self.held.contains_key(incident) {
            return Ok(false);
        }
        // Open a pidfd first, then stop THROUGH it — never a bare-pid kill, same as every stop.
        let fd = self.pidfds.open(pid)?;
        self.pidfds.send(&fd, Signal::Stop).map(|()| true)
    }

    /// SLM path ONLY: freezes `target` and holds it under `incident_id`. Never wire this
    /// to the network; remote verdicts go through [`Contain::act`].
    pub fn freeze(&mut self, incident_id: &str, target: &Target) -> Result<String, Error> {
        self.do_freeze(incident_id, target).map_err(Error)
    }

    /// Local daemon path only: forgets `incident_id` WITHOUT touching its target, which stays
    /// as it is (frozen stays frozen: fail closed). Err if the incident isn't held.
    pub fn release(&mut self, incident_id: &str) -> Result<String, Error> {
        let qi = quote(incident_id, NAME_CHARS);
        match self.held.remove(incident_id) {
            Some(_) => {
                self.persist();
                Ok(format!("released incident {qi}; target left as it is"))
            }
            None => Err(Error(format!("refused: incident {qi} not frozen by us"))),
        }
    }

    /// SLM path ONLY: absorbs a sibling `target` into an already-held PID-ONLY incident,
    /// verifying and SIGSTOP'ing it exactly as [`Contain::freeze`] does its primary. The
    /// caller vouches that `target` is in the same recorded group as the incident's primary
    /// (nyrend keys that on the process tree's window root). Thaw/kill/stop_unit on the
    /// incident, and staleness, then cover the sibling too, so it is never left stopped with
    /// nothing to thaw it. A no-op (Ok) when the incident froze a unit — its cgroup already
    /// holds the whole tree — or when this pid is already held under it. Never wire to the
    /// network; it only ever adds a local SIGSTOP, never a verdict.
    pub fn hold_also(&mut self, incident_id: &str, target: &Target) -> Result<String, Error> {
        self.do_hold_also(incident_id, target).map_err(Error)
    }

    fn do_hold_also(&mut self, incident: &str, t: &Target) -> Result<String, String> {
        check_target(t, &self.cfg)?;
        if t.unit.is_some() {
            return Err("refused: a sibling hold is pid-only".into());
        }
        let qi = quote(incident, NAME_CHARS);
        let pid = t.pid.ok_or("refused: a sibling hold needs a pid")?;
        let comm = t
            .comm
            .as_deref()
            .ok_or("refused: a sibling hold needs a comm")?;
        {
            let h = self
                .held
                .get_mut(incident)
                .ok_or_else(|| format!("refused: incident {qi} not frozen by us"))?;
            // A unit freeze holds the sibling through its cgroup already; nothing to do.
            if h.target.unit.is_some() {
                return Ok(format!(
                    "incident {qi} holds a unit; its cgroup already covers pid {pid}"
                ));
            }
            // Drop exited holds (and promote a survivor) FIRST, so a pid recycled after a
            // sibling exited cannot match a dead entry and be skipped as "already held".
            prune_dead(&self.pidfds, h);
            if h.fd.is_none() && h.extra.is_empty() {
                // Every held process of this incident is gone: treat it as no longer frozen,
                // so the caller opens a fresh incident instead of attaching to a dead one.
                return Err(format!("refused: incident {qi} not frozen by us"));
            }
            if (h.fd.is_some() && h.target.pid == Some(pid))
                || h.extra.iter().any(|(e, _)| e.pid == Some(pid))
            {
                return Ok(format!("pid {pid} already held under incident {qi}"));
            }
        }
        // Never let one incident's sibling collide with another incident's held process.
        if let Some((other, _)) = self.held.iter().find(|(id, h)| {
            id.as_str() != incident
                && ((h.fd.is_some() && h.target.pid == Some(pid))
                    || h.extra.iter().any(|(e, _)| e.pid == Some(pid)))
        }) {
            return Err(format!(
                "refused: pid {pid} already held under incident {}",
                quote(other, NAME_CHARS)
            ));
        }
        let fd = self.open_verified(pid, comm, t.start, true)?;
        protected_cgroup(&self.cfg, pid)?;
        // The fd pins the process: a successful probe proves the reads above were really it.
        self.pidfds
            .send(&fd, Signal::Probe)
            .map_err(|_| "refused: process exited during checks")?;
        // Pin identity for a restart: record the start now (the probe above proved the pid), so a
        // re-adoption can prove this sibling's identity — a start-less pid record is dropped.
        let start = t.start.or_else(|| proc_start(&self.cfg.proc_root, pid));
        // Record the sibling BEFORE its SIGSTOP (same write-before-hold rule as freeze).
        self.persist_with(&[Record::Pid {
            incident: incident.to_owned(),
            pid,
            start,
        }]);
        if let Err(e) = self.pidfds.send(&fd, Signal::Stop) {
            self.persist();
            return Err(format!("SIGSTOP failed: {e}"));
        }
        self.held
            .get_mut(incident)
            .expect("incident present above")
            .extra
            .push((Target { start, ..t.clone() }, fd));
        Ok(format!("held sibling pid {pid} (SIGSTOP): incident {qi}"))
    }

    /// Drops every record whose target is gone (unit stopped or restarted, process exited),
    /// so a stale record can't block freezing the next instance.
    fn prune_stale(&mut self) {
        let (cfg, pidfds) = (&self.cfg, &self.pidfds);
        // Drop a record only on POSITIVE evidence its target is gone; an uncertain (transient)
        // read KEEPS it, so a flaky probe never un-holds a live target — the next tick re-checks
        // and prunes it once the error clears. `liveness` can also promote a surviving sibling
        // into the primary slot without changing the count, so always rewrite rather than compare
        // lengths — the file then matches the held map even if an early return follows.
        self.held
            .retain(|_, h| liveness(cfg, pidfds, h) != Live::Gone);
        self.persist();
    }

    /// Network path: a verdict on what the VM froze under `incident_id`. `target`, if given,
    /// must match the held one; it can narrow the verdict, never re-aim it.
    pub fn act(
        &mut self,
        incident_id: &str,
        verdict: Verdict,
        target: Option<&Target>,
    ) -> Result<String, Error> {
        let r = self.do_act(incident_id, verdict, target).map_err(Error);
        // Whatever the verdict did (removed the incident, pruned a stale one, or nothing), the
        // on-disk set now reflects the held map.
        self.persist();
        r
    }

    /// Resume/thaw EVERYTHING this executor is responsible for — the operator's deliberate
    /// "release everything" before an uninstall, so no process is left frozen with nothing on the
    /// box left to thaw it. This is NEVER on the restart path — only an explicit
    /// `nyrend --release-all` / uninstall.sh reaches it.
    ///
    /// Held incidents go through the ordinary Thaw verdict ([`do_act`]), which the positive-
    /// evidence rule already makes safe: a target found positively gone is dropped (no signal); a
    /// present one is resumed; one whose state is uncertain (a transient error) is KEPT and
    /// reported, never force-signalled. After thawing every incident, whatever is still held is
    /// exactly the set that failed for real.
    ///
    /// Pending records never reached the held state (a SIGSTOP still in flight, or a transient
    /// read that left a hold unverified at restore). After an uninstall nothing will ever adopt
    /// them, so a stop that lands later would strand the target FOREVER — so each is released too,
    /// IDENTITY-EXACT this boot (see [`release_pending`]): a positively-gone target needs nothing;
    /// one that cannot be resumed or verified is KEPT pending so a rerun retries it.
    ///
    /// The on-disk set is rewritten once at the end (it carries both the residual held map and any
    /// still-pending records), and [`ReleaseAll::failed`] names every incident not released — the
    /// caller must not delete the binary/state while it is non-empty.
    pub fn release_all(&mut self) -> ReleaseAll {
        let mut messages = Vec::new();
        let ids: Vec<String> = self.held.keys().cloned().collect();
        for id in &ids {
            match self.do_act(id, Verdict::Thaw, None) {
                Ok(msg) => messages.push(msg),
                Err(e) => messages.push(format!("incident {}: {}", quote(id, NAME_CHARS), e)),
            }
        }
        // do_act removed every incident it resolved (thawed or found positively gone) and KEPT
        // every real failure (a live process it could not resume / an unverifiable state).
        for (rec, clock) in std::mem::take(&mut self.pending) {
            match self.release_pending(&rec) {
                PendingRelease::Done(msg) => messages.push(msg),
                PendingRelease::Gone => {}
                PendingRelease::Failed(msg) => {
                    messages.push(msg);
                    self.pending.push((rec, clock)); // keep it so a rerun retries
                }
            }
        }
        self.persist();
        let mut failed: Vec<String> = self.held.keys().cloned().collect();
        failed.extend(self.pending.iter().map(|(r, _)| r.incident().to_owned()));
        failed.sort_unstable();
        failed.dedup();
        ReleaseAll { messages, failed }
    }

    /// Release one still-pending record, IDENTITY-EXACT for this boot — never a bare-pid signal.
    /// A pid is resumed only when a freshly-opened pidfd probes live AND /proc still shows the
    /// recorded start time (so a recycled pid is never signalled); a unit is thawed only when its
    /// cgroup still holds the recorded inode. A positively-gone target is `Gone` (nothing to do);
    /// a live one that cannot be resumed, or a state that cannot be verified, is `Failed` (kept
    /// pending for retry).
    fn release_pending(&self, rec: &Record) -> PendingRelease {
        match rec {
            Record::Pid {
                incident,
                pid,
                start,
            } => {
                let qi = quote(incident, NAME_CHARS);
                // A start-less pid record cannot prove identity; it is dropped at restore and
                // never reaches here. Defensively, signal nothing.
                let Some(want) = start else {
                    return PendingRelease::Gone;
                };
                let fd = match self.pidfds.open(*pid) {
                    Ok(fd) => fd,
                    Err(e) if e.raw_os_error() == Some(ESRCH) => return PendingRelease::Gone,
                    Err(e) => {
                        return PendingRelease::Failed(format!(
                            "incident {qi}: pending pid {pid}: cannot open pidfd: {e}"
                        ));
                    }
                };
                // Pin the pid, then verify identity THROUGH the pin: a start time read now cannot
                // be of a recycled process (the fd keeps this one from being reaped and reused).
                match probe_live(&self.pidfds, &fd) {
                    Live::Gone => return PendingRelease::Gone,
                    Live::Uncertain => {
                        return PendingRelease::Failed(format!(
                            "incident {qi}: pending pid {pid}: cannot probe; left for retry"
                        ));
                    }
                    Live::Present => {}
                }
                match proc_start(&self.cfg.proc_root, *pid) {
                    Some(got) if got == *want => {}
                    // A different start time is a recycled pid — not ours; never signal it.
                    Some(_) => return PendingRelease::Gone,
                    // The /proc start-time read failed. If the pid has since exited (the pidfd now
                    // probes Gone) that is benign — nothing to resume; only an unverifiable LIVE
                    // pid is a failure worth keeping for retry.
                    None if probe_live(&self.pidfds, &fd) == Live::Gone => {
                        return PendingRelease::Gone;
                    }
                    None => {
                        return PendingRelease::Failed(format!(
                            "incident {qi}: pending pid {pid}: cannot read start time; left for retry"
                        ));
                    }
                }
                match self.pidfds.send(&fd, Signal::Cont) {
                    Ok(()) => {
                        PendingRelease::Done(format!("resumed pending pid {pid}: incident {qi}"))
                    }
                    Err(_) if probe_live(&self.pidfds, &fd) == Live::Gone => PendingRelease::Gone,
                    Err(e) => PendingRelease::Failed(format!(
                        "incident {qi}: pending pid {pid}: SIGCONT failed: {e}"
                    )),
                }
            }
            Record::Unit {
                incident,
                unit,
                cgroup_ino,
            } => {
                let qi = quote(incident, NAME_CHARS);
                let qu = quote(unit, NAME_CHARS);
                match unit_live(&self.cfg.cgroup_root, unit, Some(*cgroup_ino)) {
                    // Removed or re-created cgroup: the freeze we recorded is already gone.
                    Live::Gone => PendingRelease::Gone,
                    Live::Present => {
                        let knob = knob(&self.cfg.cgroup_root, unit, "cgroup.freeze");
                        match write_knob(&knob, b"0") {
                            Ok(()) => PendingRelease::Done(format!(
                                "thawed pending unit {qu}: incident {qi}"
                            )),
                            Err(e) => PendingRelease::Failed(format!(
                                "incident {qi}: pending unit {qu}: thaw failed: {e}"
                            )),
                        }
                    }
                    // Can't confirm it is still the cgroup we froze: don't force a thaw; retry.
                    Live::Uncertain => PendingRelease::Failed(format!(
                        "incident {qi}: pending unit {qu}: cannot verify cgroup; left for retry"
                    )),
                }
            }
        }
    }

    fn do_freeze(&mut self, incident: &str, t: &Target) -> Result<String, String> {
        check_target(t, &self.cfg)?;
        if let Some(unit) = &t.unit {
            check_core_unit(&self.cfg, unit)?;
            // nyrend must never freeze the unit it runs in: a unit (cgroup) freeze would pause
            // the daemon itself (incident ca5f95-1). Independent of the core-service heuristic,
            // which the self-unit also satisfies. A pid-only target is a per-process SIGSTOP
            // that can't reach nyrend, so only unit targets need this guard.
            refuse_own_unit(&self.cfg, unit)?;
        }
        self.prune_stale();
        let qi = quote(incident, NAME_CHARS);
        if let Some(h) = self.held.get(incident) {
            if h.target == *t {
                return Ok(format!("already frozen: incident {qi}"));
            }
            return Err(format!(
                "refused: incident {qi} already holds a different target"
            ));
        }
        // One incident's thaw must never unfreeze another's target (its primary or a sibling).
        let taken = self.held.iter().find(|(_, h)| {
            (t.pid.is_some() && h.fd.is_some() && h.target.pid == t.pid)
                || (t.pid.is_some() && h.extra.iter().any(|(e, _)| e.pid == t.pid))
                || (t.unit.is_some() && h.target.unit == t.unit)
        });
        if let Some((other, _)) = taken {
            return Err(format!(
                "refused: already frozen under incident {}",
                quote(other, NAME_CHARS)
            ));
        }

        let fd = match (t.pid, &t.comm) {
            (Some(pid), Some(comm)) => {
                Some(self.open_verified(pid, comm, t.start, t.unit.is_none())?)
            }
            _ => None,
        };
        if let Some(pid) = t.pid {
            protected_cgroup(&self.cfg, pid)?;
        }
        if let (Some(pid), Some(unit)) = (t.pid, &t.unit)
            && unit_of(&self.cfg, pid).as_ref() != Ok(unit)
        {
            return Err(format!(
                "refused: process not in unit {}",
                quote(unit, NAME_CHARS)
            ));
        }
        // The fd pins the process but /proc paths don't: if it's still alive, its pid can't
        // have been recycled, so the comm and cgroup reads above really were this process.
        if let Some(fd) = &fd {
            self.pidfds
                .send(fd, Signal::Probe)
                .map_err(|_| "refused: process exited during checks")?;
        }
        let mut cgroup_ino = None;
        let mut start = t.start;
        let how = if let Some(unit) = &t.unit {
            let qu = quote(unit, NAME_CHARS);
            // Before the write: if the unit restarts in between, the record goes stale (and
            // the new instance stays frozen) rather than claiming an instance we didn't freeze.
            let ino = cgroup_ino_of(&self.cfg.cgroup_root, unit)
                .map_err(|e| format!("cannot freeze unit {qu}: {e}"))?;
            cgroup_ino = Some(ino);
            let knob = knob(&self.cfg.cgroup_root, unit, "cgroup.freeze");
            // Never adopt someone else's freeze, or our thaw could undo an admin's.
            if fs::read(&knob).is_ok_and(|b| b.trim_ascii() == b"1") {
                return Ok(format!(
                    "unit {qu} was already frozen, not by us; nothing held"
                ));
            }
            // Persist the record BEFORE the freeze takes effect: a crash in between leaves a
            // record of a not-yet-frozen unit, which reconciliation drops. On a write failure,
            // containment still happens (reported once); on a freeze failure, undo the record.
            self.persist_with(&[Record::Unit {
                incident: incident.to_owned(),
                unit: unit.clone(),
                cgroup_ino: ino,
            }]);
            if let Err(e) = write_knob(&knob, b"1") {
                self.persist();
                return Err(format!("cannot freeze unit {qu}: {e}"));
            }
            format!("frozen unit {qu} (cgroup)")
        } else {
            let Some(fdref) = &fd else {
                return Err("refused: nothing to freeze".into());
            };
            let pid = t.pid.ok_or("refused: nothing to freeze")?;
            // Pin identity for a restart: record the start time now (the pidfd above proved this
            // is the intended process), so the persisted record can always prove identity on
            // re-adoption. A pid record with no start is dropped on restart — which, for a pid
            // that is still stopped, would strand it with nothing left to thaw it.
            start = t.start.or_else(|| proc_start(&self.cfg.proc_root, pid));
            self.persist_with(&[Record::Pid {
                incident: incident.to_owned(),
                pid,
                start,
            }]);
            // SIGSTOP freezes only this thread group, not its children, and a same-uid sibling can SIGCONT it; with a unit the whole cgroup is frozen instead.
            if let Err(e) = self.pidfds.send(fdref, Signal::Stop) {
                self.persist();
                return Err(format!("SIGSTOP failed: {e}"));
            }
            "frozen pid (SIGSTOP)".to_owned()
        };
        let held = Held {
            target: Target { start, ..t.clone() },
            fd,
            cgroup_ino,
            extra: Vec::new(),
        };
        self.held.insert(incident.to_owned(), held);
        Ok(format!("{how}: incident {qi}"))
    }

    /// Opens the pidfd FIRST (it pins the process, so a signal through it can't land on a
    /// recycled pid), then, if `pid_only`, requires /proc's start time to equal `start` if
    /// given, else its comm to equal `comm`, and the current comm not to be a core service's.
    /// The caller's probe then proves these reads were the pinned process.
    fn open_verified(
        &self,
        pid: i32,
        comm: &str,
        start: Option<u64>,
        pid_only: bool,
    ) -> Result<P::Handle, String> {
        let fd = self
            .pidfds
            .open(pid)
            .map_err(|e| format!("refused: cannot open pidfd for pid {pid}: {e}"))?;
        let path = self.cfg.proc_root.join(pid.to_string()).join("comm");
        let mut read =
            fs::read(path).map_err(|e| format!("refused: cannot read comm of pid {pid}: {e}"))?;
        if read.last() == Some(&b'\n') {
            read.pop();
        }
        let qr = quote(&String::from_utf8_lossy(&read), NAME_CHARS);
        // Unit mode freezes the unit, and pid-in-unit plus the probe prove identity, so a target
        // that exec'd since it was flagged (new comm) must still be frozen. In pid-only mode, a
        // matching start time (exec keeps it, pid reuse changes it) proves the same.
        if pid_only && let Some(want) = start {
            let got = fs::read(self.cfg.proc_root.join(pid.to_string()).join("stat"))
                .ok()
                .and_then(|s| start_time(&s))
                .ok_or_else(|| format!("refused: cannot read start time of pid {pid}"))?;
            if got != want {
                return Err(format!(
                    "refused: pid {pid} started at {got}, not {want} (pid reuse)"
                ));
            }
        } else if pid_only && read != comm.as_bytes() {
            return Err(format!(
                "refused: pid {pid} is {qr}, not {} (pid reuse or redirect)",
                quote(comm, NAME_CHARS)
            ));
        }
        if pid_only && protected_comm(&self.cfg, pid, &read) {
            return Err(format!("refused: protected process {qr}"));
        }
        Ok(fd)
    }

    fn do_act(
        &mut self,
        incident: &str,
        verdict: Verdict,
        target: Option<&Target>,
    ) -> Result<String, String> {
        let qi = quote(incident, NAME_CHARS);
        let h = self
            .held
            .get_mut(incident)
            .ok_or_else(|| format!("refused: incident {qi} not frozen by us"))?;
        match liveness(&self.cfg, &self.pidfds, h) {
            Live::Present => {}
            Live::Gone => {
                self.held.remove(incident);
                return Err(format!(
                    "refused: incident {qi}'s target is gone (unit restarted or stopped, or process exited); nothing done"
                ));
            }
            // Positive-evidence rule: a transient failure to verify the target (EPERM/EIO/EINTR,
            // an unreadable /proc or cgroup) is NOT proof it is gone. Keep the hold and signal
            // nothing — a flaky probe must never thaw or strand a live hold — and report it as
            // retryable so the control plane re-issues the verdict once the error clears.
            Live::Uncertain => {
                return Err(format!(
                    "retryable: incident {qi}'s target could not be verified (transient error); hold kept, retry"
                ));
            }
        }
        if let Some(t) = target {
            check_target(t, &self.cfg)?;
            // A pid or comm may name the primary or any absorbed sibling (a promotion by `stale`
            // above can have moved a sibling into the primary slot). Each field, when given,
            // must match one of the held targets; the unit is the primary's.
            let held_pid =
                |p: Option<i32>| p == h.target.pid || h.extra.iter().any(|(e, _)| e.pid == p);
            let held_comm = |c: &Option<String>| {
                *c == h.target.comm || h.extra.iter().any(|(e, _)| e.comm == *c)
            };
            let fits = (t.pid.is_none() || held_pid(t.pid))
                && (t.comm.is_none() || held_comm(&t.comm))
                && (t.unit.is_none() || t.unit == h.target.unit);
            if !fits {
                return Err(format!("refused: target is not what incident {qi} froze"));
            }
        }

        match verdict {
            Verdict::Thaw => {
                if let Some(unit) = &h.target.unit {
                    write_knob(&knob(&self.cfg.cgroup_root, unit, "cgroup.freeze"), b"0")
                        .map_err(|e| format!("thaw failed: {e}"))?;
                } else {
                    // Resume the primary and every absorbed sibling. A SIGCONT that fails only
                    // because the process has exited is fine (nothing to resume) — so one reaped
                    // pid never strands the rest — but a SIGCONT that fails while the process is
                    // still there (e.g. EPERM) is a real failure: keep the record so the verdict
                    // can be retried, rather than report success with a process left stopped.
                    h.fd.as_ref().ok_or("refused: no held pidfd")?;
                    let mut stuck = false;
                    for fd in h.fd.iter().chain(h.extra.iter().map(|(_, fd)| fd)) {
                        // A SIGCONT that fails only because the pid is POSITIVELY gone (ESRCH) is
                        // fine — nothing to resume. A failure with the pid still present, OR a
                        // transient error that leaves its state uncertain, keeps the incident so
                        // the thaw is retried, rather than report a process resumed that wasn't.
                        if self.pidfds.send(fd, Signal::Cont).is_err()
                            && probe_live(&self.pidfds, fd) != Live::Gone
                        {
                            stuck = true;
                        }
                    }
                    if stuck {
                        return Err(format!(
                            "thaw: a held process could not be resumed; incident {qi} kept"
                        ));
                    }
                }
                self.held.remove(incident);
                Ok(format!("thawed incident {qi}"))
            }
            Verdict::Kill => {
                let fd = h
                    .fd
                    .as_ref()
                    .ok_or_else(|| format!("refused: incident {qi} holds no pid; use stop_unit"))?;
                if let Some(unit) = &h.target.unit {
                    // The unit is the containment scope, so kill means kill the unit. In a frozen
                    // cgroup a SIGKILL stays pending, so thaw it: a task with a pending SIGKILL
                    // dies before running any user code.
                    let qu = quote(unit, NAME_CHARS);
                    let freeze = knob(&self.cfg.cgroup_root, unit, "cgroup.freeze");
                    write_knob(&knob(&self.cfg.cgroup_root, unit, "cgroup.kill"), b"1")
                        .map_err(|e| format!("cannot kill unit {qu}: {e}"))?;
                    let _ = write_knob(&freeze, b"0");
                    if !self.pidfds.wait_exit(fd, KILL_WAIT).unwrap_or(false) {
                        let _ = write_knob(&freeze, b"1");
                        return Err(format!(
                            "kill did not end pid within 2s; unit {qu} re-frozen"
                        ));
                    }
                    self.held.remove(incident);
                    return Ok(format!(
                        "killed unit {qu} (cgroup.kill); pid exited: incident {qi}"
                    ));
                }
                // The primary and every absorbed sibling: SIGKILL them all (best-effort — a
                // send error means that one already exited, which is fine), then require each to
                // be gone. Best-effort so one reaped sibling can't abort the loop and strand the
                // rest; the record is kept (fail closed) only if some pid is still alive.
                let held: Vec<&P::Handle> = std::iter::once(fd)
                    .chain(h.extra.iter().map(|(_, fd)| fd))
                    .collect();
                let n = held.len();
                for fd in &held {
                    let _ = self.pidfds.send(fd, Signal::Kill);
                }
                if held
                    .iter()
                    .any(|fd| !self.pidfds.wait_exit(fd, KILL_WAIT).unwrap_or(false))
                {
                    return Err("kill did not end pid within 2s; still held".into());
                }
                self.held.remove(incident);
                Ok(format!("killed {n} pid(s): incident {qi}"))
            }
            Verdict::StopUnit => {
                let unit = match (&h.target.unit, h.target.pid, &h.fd) {
                    (Some(unit), _, _) => unit.clone(),
                    (None, Some(pid), Some(fd)) => {
                        let unit = unit_of(&self.cfg, pid)?;
                        // While the process lives its pid can't be recycled, so the cgroup
                        // read above really was this process.
                        self.pidfds
                            .send(fd, Signal::Probe)
                            .map_err(|e| format!("refused: held process is gone: {e}"))?;
                        unit
                    }
                    _ => return Err("refused: no unit or live pid to stop".into()),
                };
                // stop_unit cgroup.kills the whole unit, so it must never land on nyrend's own
                // unit either, even when the unit was derived from a pid-only hold (ca5f95-1).
                refuse_own_unit(&self.cfg, &unit)?;
                let qu = quote(&unit, NAME_CHARS);
                let frozen = h.target.unit.is_some();
                let freeze = knob(&self.cfg.cgroup_root, &unit, "cgroup.freeze");
                // Kill first: systemctl stop sends SIGTERM then SIGCONT, which would let the
                // target run (and trap TERM) for up to TimeoutStopSec. cgroup.kill SIGKILLs the
                // whole subtree, frozen or stopped, so none of its code runs again.
                write_knob(&knob(&self.cfg.cgroup_root, &unit, "cgroup.kill"), b"1")
                    .map_err(|e| format!("cannot kill unit {qu}: {e}"))?;
                if frozen {
                    // Only dying tasks are left; a frozen cgroup would hang systemd's ExecStop.
                    let _ = write_knob(&freeze, b"0");
                }
                // argv, never a shell; `--` ends options even though a name can't start with '-'.
                let stopped = std::process::Command::new(&self.cfg.systemctl)
                    .args(["stop", "--", &unit])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("cannot run systemctl: {e}"))
                    .and_then(|child| stop_output(child, &qu))
                    .and_then(|out| {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        let qs = quote(&stderr, STDERR_CHARS);
                        let unknown = stderr.contains("not loaded") || stderr.contains("not found");
                        if out.status.success() {
                            Ok(format!("systemctl stop {qu}: {}, stderr {qs}", out.status))
                        } else if unknown && cgroup_gone_or_empty(&self.cfg.cgroup_root, &unit) {
                            // A transient unit (systemd-run --collect) that cgroup.kill ended
                            // is already collected, so systemctl can't find it: it's stopped.
                            Ok(format!("unit {qu} ended by kill (systemctl: {qs})"))
                        } else {
                            Err(format!("systemctl stop {qu}: {}, stderr {qs}", out.status))
                        }
                    });
                match stopped {
                    Ok(detail) => {
                        // Stopping the primary's unit cgroup.kills everything in it, but an
                        // absorbed sibling may live in another cgroup: SIGKILL every sibling,
                        // best-effort and unconditionally, so none is left STOPPED once the incident
                        // is gone. A SIGKILL to an already-exited pidfd is a no-op (ESRCH), so this
                        // never strands one by skipping it on a flaky probe; it also never promotes
                        // a sibling and re-derives a second unit to stop (kill is the whole point of
                        // StopUnit — the sibling dies, it is not re-held for a widening retry).
                        //
                        // Accepted residual (v0.1.4; decoupled confirm-and-retry is v0.1.5): a
                        // sibling still not exited after KILL_WAIT is TYPICALLY in uninterruptible
                        // sleep, where SIGKILL (which cannot be caught or ignored) reaps it the
                        // instant it leaves that state, so it never runs its own code again; the
                        // incident is released now (not re-held, which would widen a retry to a
                        // unit-wide stop). The report states only what was observed — the exit was
                        // not confirmed — without asserting the cause or that the signal landed.
                        let mut unconfirmed = Vec::new();
                        for (t, fd) in &h.extra {
                            let _ = self.pidfds.send(fd, Signal::Kill);
                            if !self.pidfds.wait_exit(fd, KILL_WAIT).unwrap_or(false)
                                && probe_live(&self.pidfds, fd) != Live::Gone
                                && let Some(pid) = t.pid
                            {
                                unconfirmed.push(pid);
                            }
                        }
                        self.held.remove(incident);
                        if unconfirmed.is_empty() {
                            Ok(detail)
                        } else {
                            Ok(format!(
                                "{detail}; exit not confirmed for sibling pid(s) {unconfirmed:?} (SIGKILL issued best-effort)"
                            ))
                        }
                    }
                    Err(detail) => {
                        // Kept, and re-frozen so a Restart= respawn comes up frozen (fail closed).
                        if frozen {
                            let _ = write_knob(&freeze, b"1");
                        }
                        Err(detail)
                    }
                }
            }
        }
    }
}

/// Waits for `systemctl stop` up to [`STOP_WAIT`], else kills it and fails. Only stderr is
/// kept, up to 64 KiB.
fn stop_output(mut child: Child, qu: &str) -> Result<Output, String> {
    let pipe = child.stderr.take();
    let (tx, rx) = mpsc::channel();
    // Never joined: a grandchild may hold the pipe open. If no thread starts, the closure (and
    // with it the pipe and tx) drops and stderr comes back empty.
    let _ = thread::Builder::new().spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = pipe {
            let _ = pipe.take(64 << 10).read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });
    let Some(status) = wait_child(&mut child, STOP_WAIT) else {
        let _ = child.kill();
        wait_child(&mut child, KILL_WAIT);
        return Err(format!("systemctl stop {qu} timed out after {STOP_WAIT:?}"));
    };
    let stderr = rx.recv_timeout(Duration::from_secs(1)).unwrap_or_default();
    Ok(Output {
        status,
        stdout: Vec::new(),
        stderr,
    })
}

/// Polls `child` until it exits, or None once `wait` has passed.
fn wait_child(child: &mut Child, wait: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + wait;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => return None,
        }
    }
}

/// ESRCH ("no such process"). The real pidfd probe (Linux-only — the only platform with a real
/// `SysPidfds`) surfaces it through `io::Error::last_os_error()` once the target has exited, so a
/// pid that is POSITIVELY gone is told apart from a merely transient probe failure by its errno,
/// never by `is_err()` alone. On non-Linux (tests with the fake pidfd) the same value stands in.
#[cfg(target_os = "linux")]
const ESRCH: i32 = libc::ESRCH;
#[cfg(not(target_os = "linux"))]
const ESRCH: i32 = 3;

/// Three-valued liveness. `Gone` is POSITIVE evidence the target is gone or no longer the same
/// (ESRCH on a pid probe; the cgroup removed or now holding a different inode). `Uncertain` is
/// any other, transient failure (EPERM/EINTR/EIO/EMFILE, an unreadable /proc or cgroup): the
/// target may well still be held, so the record is KEPT and retried — never thawed, pruned or
/// signalled on it. `Present` is positive evidence it is still the target we hold.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Live {
    Present,
    Gone,
    Uncertain,
}

/// Liveness of one held pid, from a signal-0 probe through its pidfd (which pins the pid, so
/// this can never land on a recycled one). ESRCH means it exited; any other error is transient.
fn probe_live<P: Pidfds>(pidfds: &P, fd: &P::Handle) -> Live {
    match pidfds.send(fd, Signal::Probe) {
        Ok(()) => Live::Present,
        Err(e) if e.raw_os_error() == Some(ESRCH) => Live::Gone,
        Err(_) => Live::Uncertain,
    }
}

/// Liveness of a held unit's cgroup. `Present` only when it is the exact cgroup we froze (same
/// inode); `Gone` when it was removed (stopped) or replaced (restarted — a different inode);
/// `Uncertain` when the inode could not be read for a transient reason (keep it and retry,
/// rather than mistake a flaky read for a vanished unit).
fn unit_live(cgroup_root: &Path, unit: &str, want_ino: Option<u64>) -> Live {
    match cgroup_ino_of(cgroup_root, unit) {
        Ok(ino) if Some(ino) == want_ino => Live::Present,
        Ok(_) => Live::Gone,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Live::Gone,
        Err(_) => Live::Uncertain,
    }
}

/// Liveness of a record's target. A unit is judged by its cgroup inode; a pid-mode hold by a
/// probe of every held pid, after [`prune_dead`] has dropped the ones POSITIVELY gone and (if
/// the primary itself is positively gone) promoted a survivor into the primary slot. `Gone`
/// only once every held pid is positively gone; `Uncertain` if any surviving pid's probe failed
/// transiently — so one flaky probe never strands the rest, and nothing is thawed or pruned.
fn liveness<P: Pidfds>(cfg: &Config, pidfds: &P, h: &mut Held<P::Handle>) -> Live {
    match &h.target.unit {
        Some(unit) => unit_live(&cfg.cgroup_root, unit, h.cgroup_ino),
        None => {
            prune_dead(pidfds, h);
            // Re-probe what remains. `prune_dead` dropped the positively-gone ones, but a pid can
            // still turn Gone in the window between its passes — count present / uncertain, ignore
            // Gone, so an all-gone (or empty) set is Gone and a single flaky probe is Uncertain.
            let (mut present, mut uncertain) = (false, false);
            for fd in h.fd.iter().chain(h.extra.iter().map(|(_, fd)| fd)) {
                match probe_live(pidfds, fd) {
                    Live::Present => present = true,
                    Live::Uncertain => uncertain = true,
                    Live::Gone => {}
                }
            }
            if uncertain {
                Live::Uncertain
            } else if present {
                Live::Present
            } else {
                Live::Gone
            }
        }
    }
}

/// Pid mode only: drops the siblings whose process is POSITIVELY gone (ESRCH) and, when the
/// primary is positively gone (or already absent) but a sibling survives, moves that sibling
/// into the primary slot so the single-target verdict paths keep working. A sibling (or the
/// primary) whose probe failed transiently is KEPT — it may still be stopped, and nothing must
/// strand it. A unit hold is left untouched (its cgroup, not a pidfd, is what proves liveness).
fn prune_dead<P: Pidfds>(pidfds: &P, h: &mut Held<P::Handle>) {
    if h.target.unit.is_some() {
        return;
    }
    h.extra
        .retain(|(_, fd)| probe_live(pidfds, fd) != Live::Gone);
    let primary_gone =
        h.fd.as_ref()
            .is_none_or(|fd| probe_live(pidfds, fd) == Live::Gone);
    if primary_gone {
        if h.extra.is_empty() {
            h.fd = None;
        } else {
            let (target, fd) = h.extra.remove(0);
            h.target = target;
            h.fd = Some(fd);
        }
    }
}

fn cgroup_ino_of(cgroup_root: &Path, unit: &str) -> io::Result<u64> {
    Ok(fs::metadata(cgroup_root.join("system.slice").join(unit))?.ino())
}

fn check_target(t: &Target, cfg: &Config) -> Result<(), String> {
    if t.start.is_some() && t.pid.is_none() {
        return Err("refused: a start time needs a pid".into());
    }
    match (t.pid, &t.comm) {
        (Some(pid), Some(comm)) => {
            if pid <= 1 {
                return Err(format!("refused: pid {pid} must be > 1"));
            }
            if pid == cfg.self_pid || pid == cfg.parent_pid {
                return Err(format!("refused: pid {pid} is this executor or its parent"));
            }
            if comm.is_empty() || comm.len() > COMM_MAX {
                return Err(format!("refused: comm must be 1..={COMM_MAX} bytes"));
            }
        }
        (None, None) if t.unit.is_some() => {}
        _ => {
            return Err("refused: target must be {pid, comm}, {pid, comm, unit} or {unit}".into());
        }
    }
    t.unit.as_deref().map_or(Ok(()), check_unit)
}

/// Field 22 (start time) of a `/proc/<pid>/stat` line. The comm (field 2) is in parens and
/// may hold spaces and ')', so fields are counted after the last ')', where field 3 starts.
fn start_time(stat: &[u8]) -> Option<u64> {
    let rest = &stat[stat.iter().rposition(|&b| b == b')')? + 1..];
    std::str::from_utf8(rest)
        .ok()?
        .split_ascii_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

/// pid-only mode: a core service's comm, running that service's binary or none we can read (as
/// root, only kernel threads and zombies, which an attacker can't fake). Comm alone is spoofable.
/// Protection status for the ADOPT path, three-valued. The freeze path (`protected_comm` /
/// `protected_cgroup`) treats an unreadable /proc as protected — refuse to freeze, the safe side
/// there. Adoption must NOT drop a live recorded hold on a transient read, so this returns
/// `Uncertain` on any read failure of the files the check needs (the record stays Pending and
/// retries) and `Protected` only on positive evidence. The positive-decision bits reuse the same
/// helpers (`CoreService::runs`, `packaged`, `cgroup_exes`, `cgroup_unit`); keep them in step with
/// `protected_comm` / `protected_unit`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum AdoptProt {
    Clear,
    Protected,
    Uncertain,
}

fn adopt_protection(cfg: &Config, pid: i32, comm: &[u8]) -> AdoptProt {
    let proc = cfg.proc_root.join(pid.to_string());
    // comm-named core service: confirmed only by its binary. An unreadable `exe` is uncertain
    // (the freeze path treats it as protected; adoption keeps + retries instead of dropping).
    if let Some(core) = CORE
        .iter()
        .find(|c| c.comms.iter().any(|p| comm == p.as_bytes()))
    {
        match fs::read_link(proc.join("exe")) {
            Ok(link) if core.runs(cfg, &proc, &link) => return AdoptProt::Protected,
            Ok(_) => {}
            Err(_) => return AdoptProt::Uncertain,
        }
    }
    // cgroup-unit core service (mirrors `protected_cgroup` -> `protected_unit`).
    let raw = match fs::read(proc.join("cgroup")) {
        Ok(raw) => raw,
        Err(_) => return AdoptProt::Uncertain,
    };
    let Some(path) = String::from_utf8_lossy(&raw)
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::to_owned)
    else {
        return AdoptProt::Clear; // no cgroup v2 path: nothing further to protect against
    };
    let Some(unit) = nyren_common::cgroup_unit(&path) else {
        return AdoptProt::Clear;
    };
    let Some(core) = CORE.iter().find(|c| c.names.contains(&base_name(unit))) else {
        return AdoptProt::Clear;
    };
    let mut dir = cfg.cgroup_root.clone();
    for c in path.split('/').filter(|c| !c.is_empty()) {
        dir.push(c);
        if c == unit {
            break;
        }
    }
    let mut exes = Vec::new();
    match cgroup_exes(&cfg.proc_root, &dir, &mut exes) {
        Ok(()) => {}
        Err(_) => return AdoptProt::Uncertain,
    }
    // An EMPTY list is not positive evidence: `cgroup_exes` silently skips a member whose `exe`
    // read failed, so empty can mean all-skipped (transient) rather than genuinely no processes.
    // Keep + retry rather than Drop a live hold (the freeze path treats empty as protected — its
    // safe side; adoption's safe side is to not drop).
    if exes.is_empty() {
        return AdoptProt::Uncertain;
    }
    // Protected if it runs the core binary or the unit file is packaged — the same positive test
    // as `protected_unit`, just without folding a read error into it.
    if exes.iter().any(|(p, l)| core.runs(cfg, p, l)) || packaged(cfg, unit) {
        AdoptProt::Protected
    } else {
        AdoptProt::Clear
    }
}

fn protected_comm(cfg: &Config, pid: i32, comm: &[u8]) -> bool {
    let proc = cfg.proc_root.join(pid.to_string());
    CORE.iter()
        .find(|c| c.comms.iter().any(|p| comm == p.as_bytes()))
        .is_some_and(|c| fs::read_link(proc.join("exe")).map_or(true, |l| c.runs(cfg, &proc, &l)))
}

/// A unit name without its `.service`/`.scope` suffix and any template instance:
/// `sshd@3.service` -> `sshd`, `init.scope` -> `init`.
fn base_name(name: &str) -> &str {
    let n = [".service", ".scope"]
        .iter()
        .find_map(|s| name.strip_suffix(s))
        .unwrap_or(name);
    n.split_once('@').map_or(n, |(program, _)| program)
}

/// A unit named like a core service is protected unless it's an impostor: we saw processes in
/// `dir`, its cgroup with every sub-cgroup, none runs that service's binary, and its unit file
/// isn't [`packaged`] (read only then, so a genuine service pays nothing). Empty or unreadable
/// stays protected (the safe side). Nothing is read unless the name matched.
fn protected_unit(cfg: &Config, unit: &str, dir: &Path) -> bool {
    let Some(core) = CORE.iter().find(|c| c.names.contains(&base_name(unit))) else {
        return false;
    };
    let mut exes = Vec::new();
    cgroup_exes(&cfg.proc_root, dir, &mut exes).is_err()
        || exes.is_empty()
        || exes.iter().any(|(proc, link)| core.runs(cfg, proc, link))
        || packaged(cfg, unit)
}

/// Where systemd looks for a system unit's file, by precedence.
/// shortcut: skips the `*.control`, `*.attached` and generator dirs, so a core unit defined
/// only there counts as not packaged; add them if a real one ever is.
const UNIT_DIRS: &[&str] = &[
    "run/systemd/transient",
    "etc/systemd/system",
    "run/systemd/system",
    "usr/local/lib/systemd/system",
    "usr/lib/systemd/system",
    "lib/systemd/system",
];

/// Where a distro's unit files resolve: its package dirs, or NixOS's store.
const PACKAGED: &[&str] = &["usr/lib/systemd", "lib/systemd", "nix/store"];

/// The unit's file is the distro's: the first one systemd would load (an /etc file overrides the
/// vendor one; an instance's own file, else its template's) resolves under [`PACKAGED`], as
/// Ubuntu's /etc alias symlinks and NixOS's /etc/static chain do. Masked (-> /dev/null),
/// transient, admin-written or missing (any `.scope`) is not. Only root can write these dirs or
/// create a system unit, so this shields nothing a root attacker couldn't already (note 2).
fn packaged(cfg: &Config, unit: &str) -> bool {
    let Some(stem) = unit.strip_suffix(".service") else {
        return false;
    };
    let template = stem
        .split_once('@')
        .map(|(program, _)| format!("{program}@.service"));
    for name in [Some(unit), template.as_deref()].into_iter().flatten() {
        for dir in UNIT_DIRS {
            let file = cfg.root.join(dir).join(name);
            if fs::symlink_metadata(&file).is_ok() {
                let (Ok(real), Ok(root)) = (fs::canonicalize(file), fs::canonicalize(&cfg.root))
                else {
                    return false;
                };
                return PACKAGED.iter().any(|d| real.starts_with(root.join(d)));
            }
        }
    }
    false
}

/// Appends `(/proc/<pid>, its exe link)` for every process in `dir` and its sub-cgroups; one
/// that exited mid-scan has no link and is skipped.
fn cgroup_exes(proc_root: &Path, dir: &Path, exes: &mut Vec<(PathBuf, PathBuf)>) -> io::Result<()> {
    for pid in fs::read_to_string(dir.join("cgroup.procs"))?.split_whitespace() {
        let proc = proc_root.join(pid);
        if let Ok(link) = fs::read_link(proc.join("exe")) {
            exes.push((proc, link));
        }
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            cgroup_exes(proc_root, &entry.path(), exes)?;
        }
    }
    Ok(())
}

/// Refuses a core service's unit, judged by its cgroup (where freeze writes).
fn check_core_unit(cfg: &Config, unit: &str) -> Result<(), String> {
    // A template instance lives under system-x.slice/, so it's missing here and stays protected:
    // fail closed, since `knob` can't freeze or stop it there anyway (README note 4).
    let dir = cfg.cgroup_root.join("system.slice").join(unit);
    if protected_unit(cfg, unit, &dir) {
        return Err(format!(
            "refused: protected unit {}",
            quote(unit, NAME_CHARS)
        ));
    }
    Ok(())
}

/// `^[A-Za-z0-9][A-Za-z0-9@._-]*\.(service|scope)$`, at most 256 bytes. The leading
/// alphanumeric keeps it from reading as a CLI option; no '/' means no path traversal.
/// A scope is a container's or `systemd-run --scope`'s cgroup under `system.slice`.
fn check_unit(name: &str) -> Result<(), String> {
    let q = quote(name, NAME_CHARS);
    name.strip_suffix(".service")
        .or_else(|| name.strip_suffix(".scope"))
        .filter(|b| {
            name.len() <= UNIT_MAX
                && b.bytes().next().is_some_and(|c| c.is_ascii_alphanumeric())
                && b.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"@._-".contains(&c))
        })
        .ok_or_else(|| format!("refused: bad unit name {q}"))?;
    Ok(())
}

/// The system service a process runs in: the first component after `/system.slice/` in its
/// cgroup v2 path (it may sit in a sub-cgroup of its unit), validated like any unit name.
fn unit_of(cfg: &Config, pid: i32) -> Result<String, String> {
    let path = cgroup_path(&cfg.proc_root, pid)?;
    // The root-managed unit (`cgroup_unit`, the same resolver protection uses), required to sit
    // directly under system.slice, where its cgroup.freeze lives.
    let unit = nyren_common::cgroup_unit(&path)
        .filter(|&u| {
            path.strip_prefix("/system.slice/")
                .and_then(|rest| rest.split('/').next())
                == Some(u)
        })
        .ok_or_else(|| {
            format!(
                "refused: process is not in a system service (cgroup {})",
                quote(&path, NAME_CHARS)
            )
        })?;
    check_unit(unit)?;
    check_core_unit(cfg, unit)?;
    Ok(unit.to_owned())
}

/// Refuses a process inside a core service's unit, such as ascii-agent's `sh` loops or an
/// sshd session. Unlike comm, a process can't change its cgroup without root.
fn protected_cgroup(cfg: &Config, pid: i32) -> Result<(), String> {
    let path = cgroup_path(&cfg.proc_root, pid)?;
    // The unit is what's judged: a slice holds no processes in cgroup v2, and below the unit is
    // its own (Delegate=yes) tree, which the service can name freely. `cgroup_unit` takes the
    // outermost component, the same unit labelling and freezing use.
    let protected = match nyren_common::cgroup_unit(&path) {
        Some(unit) => {
            let mut dir = cfg.cgroup_root.clone();
            for c in path.split('/').filter(|c| !c.is_empty()) {
                dir.push(c);
                if c == unit {
                    break;
                }
            }
            protected_unit(cfg, unit, &dir)
        }
        None => false,
    };
    if protected {
        return Err(format!(
            "refused: protected process (cgroup {})",
            quote(&path, NAME_CHARS)
        ));
    }
    Ok(())
}

/// A process's cgroup v2 path, from the `0::` line of /proc/<pid>/cgroup.
fn cgroup_path(proc_root: &Path, pid: i32) -> Result<String, String> {
    let raw = fs::read(proc_root.join(pid.to_string()).join("cgroup"))
        .map_err(|e| format!("refused: cannot read cgroup of pid {pid}: {e}"))?;
    String::from_utf8_lossy(&raw)
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::to_owned)
        .ok_or_else(|| "refused: process has no cgroup v2 path".into())
}

/// nyrend's own unit, from its own cgroup, so it never aims a freeze at the unit it runs in.
/// `None` when its cgroup can't be read or it is in no unit.
fn own_unit(cfg: &Config) -> Option<String> {
    let path = cgroup_path(&cfg.proc_root, cfg.self_pid).ok()?;
    nyren_common::cgroup_unit(&path).map(str::to_owned)
}

/// Refuses an action that would freeze or kill the whole cgroup of nyrend's own unit.
fn refuse_own_unit(cfg: &Config, unit: &str) -> Result<(), String> {
    if own_unit(cfg).as_deref() == Some(unit) {
        return Err(format!(
            "refused: that is nyrend's own unit {}",
            quote(unit, NAME_CHARS)
        ));
    }
    Ok(())
}

/// A control file (`cgroup.freeze`, `cgroup.kill`) of a unit's cgroup.
fn knob(cgroup_root: &Path, unit: &str, file: &str) -> PathBuf {
    cgroup_root.join("system.slice").join(unit).join(file)
}

/// The unit's cgroup is gone, or holds no process (delegated descendants included).
fn cgroup_gone_or_empty(cgroup_root: &Path, unit: &str) -> bool {
    let dir = cgroup_root.join("system.slice").join(unit);
    matches!(dir.try_exists(), Ok(false))
        || fs::read_to_string(dir.join("cgroup.events"))
            .is_ok_and(|e| e.lines().any(|l| l == "populated 0"))
}

/// No create: a missing knob means no such cgroup, so fail instead of leaving a stray file.
fn write_knob(path: &Path, value: &[u8]) -> io::Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .open(path)?
        .write_all(value)
}

/// Hostile text for a message: truncated by chars, then quoted with Rust's escaping, which
/// also escapes control and invisible chars (U+2028, bidi overrides), so newlines or injected
/// instructions never reach the LLM unquoted.
fn quote(s: &str, max_chars: usize) -> String {
    let mut t: String = s.chars().take(max_chars).collect();
    if s.chars().nth(max_chars).is_some() {
        t.push('…');
    }
    format!("{t:?}")
}
