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

#[cfg(test)]
mod tests;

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
}

impl Contain {
    pub fn new(cfg: Config) -> Self {
        Self::with_pidfds(cfg, SysPidfds)
    }
}

impl<P: Pidfds> Contain<P> {
    pub fn with_pidfds(cfg: Config, pidfds: P) -> Self {
        Self {
            cfg,
            pidfds,
            held: HashMap::new(),
        }
    }

    /// Whether an executor incident holds `pid` on its own pid (a pid-mode SIGSTOP), as the same
    /// live process. Unit holds (a frozen cgroup) are excluded: there the freeze is the
    /// containment and a member's pre-verdict stop must still be lifted. The single resume gate.
    pub fn holds_pid(&self, pid: i32) -> bool {
        let same = |start: Option<u64>| {
            start.is_none_or(|want| proc_start(&self.cfg.proc_root, pid) == Some(want))
        };
        self.held
            .values()
            .filter(|h| h.cgroup_ino.is_none())
            .any(|h| {
                (h.target.pid == Some(pid) && same(h.target.start))
                    || h.extra
                        .iter()
                        .any(|(e, _)| e.pid == Some(pid) && same(e.start))
            })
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
            Some(_) => Ok(format!("released incident {qi}; target left as it is")),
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
        self.pidfds
            .send(&fd, Signal::Stop)
            .map_err(|e| format!("SIGSTOP failed: {e}"))?;
        self.held
            .get_mut(incident)
            .expect("incident present above")
            .extra
            .push((t.clone(), fd));
        Ok(format!("held sibling pid {pid} (SIGSTOP): incident {qi}"))
    }

    /// Drops every record whose target is gone (unit stopped or restarted, process exited),
    /// so a stale record can't block freezing the next instance.
    fn prune_stale(&mut self) {
        let (cfg, pidfds) = (&self.cfg, &self.pidfds);
        self.held.retain(|_, h| !stale(cfg, pidfds, h));
    }

    /// Network path: a verdict on what the VM froze under `incident_id`. `target`, if given,
    /// must match the held one; it can narrow the verdict, never re-aim it.
    pub fn act(
        &mut self,
        incident_id: &str,
        verdict: Verdict,
        target: Option<&Target>,
    ) -> Result<String, Error> {
        self.do_act(incident_id, verdict, target).map_err(Error)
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
            write_knob(&knob, b"1").map_err(|e| format!("cannot freeze unit {qu}: {e}"))?;
            format!("frozen unit {qu} (cgroup)")
        } else {
            let Some(fd) = &fd else {
                return Err("refused: nothing to freeze".into());
            };
            // SIGSTOP freezes only this thread group, not its children, and a same-uid sibling can SIGCONT it; with a unit the whole cgroup is frozen instead.
            self.pidfds
                .send(fd, Signal::Stop)
                .map_err(|e| format!("SIGSTOP failed: {e}"))?;
            "frozen pid (SIGSTOP)".to_owned()
        };
        let held = Held {
            target: t.clone(),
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
        if stale(&self.cfg, &self.pidfds, h) {
            self.held.remove(incident);
            return Err(format!(
                "refused: incident {qi}'s target is gone (unit restarted or stopped, or process exited); nothing done"
            ));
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
                        if self.pidfds.send(fd, Signal::Cont).is_err()
                            && self.pidfds.send(fd, Signal::Probe).is_ok()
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
                        // absorbed sibling may live in another cgroup: SIGKILL any that survive
                        // so no held process is left stopped once the incident is gone.
                        for (_, fd) in &h.extra {
                            if self.pidfds.send(fd, Signal::Probe).is_ok() {
                                let _ = self.pidfds.send(fd, Signal::Kill);
                                let _ = self.pidfds.wait_exit(fd, KILL_WAIT);
                            }
                        }
                        self.held.remove(incident);
                        Ok(detail)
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

/// A record whose target is gone: its unit's cgroup was removed or recreated (stopped or
/// restarted), or, in pid mode, every held process (the primary and any absorbed sibling)
/// exited. In pid mode this also prunes the exited siblings and, if the primary itself is
/// gone while a sibling lives on, promotes that sibling to primary so a verdict still lands.
fn stale<P: Pidfds>(cfg: &Config, pidfds: &P, h: &mut Held<P::Handle>) -> bool {
    match &h.target.unit {
        Some(unit) => cgroup_ino_of(&cfg.cgroup_root, unit).ok() != h.cgroup_ino,
        None => {
            prune_dead(pidfds, h);
            h.fd.is_none() && h.extra.is_empty()
        }
    }
}

/// Pid mode only: drops the siblings whose process has exited and, when the primary is gone
/// but a sibling survives, moves that sibling into the primary slot so the single-target
/// verdict paths keep working. A unit hold is left untouched (its cgroup, not a pidfd, is
/// what proves liveness).
fn prune_dead<P: Pidfds>(pidfds: &P, h: &mut Held<P::Handle>) {
    if h.target.unit.is_some() {
        return;
    }
    h.extra
        .retain(|(_, fd)| pidfds.send(fd, Signal::Probe).is_ok());
    let primary_gone =
        h.fd.as_ref()
            .is_none_or(|fd| pidfds.send(fd, Signal::Probe).is_err());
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

/// Tamper re-assert primitives, owner-side: the only place OUTSIDE a held incident that writes a
/// freezer knob or re-stops a pid, so every freeze/signal in the workspace stays in this module.
/// The pipeline detects the tamper and calls these; the cgroup inode pinning is a later change.
pub fn reassert_freeze(dir: &Path) -> io::Result<()> {
    write_knob(&dir.join("cgroup.freeze"), b"1")
}

pub fn reassert_move(dir: &Path, pid: i32) -> io::Result<()> {
    write_knob(&dir.join("cgroup.procs"), pid.to_string().as_bytes())
}

pub fn reassert_stop(pid: i32) -> io::Result<()> {
    let pidfds = SysPidfds;
    // Open a pidfd first, then stop THROUGH it — never a bare-pid kill, same as every other stop.
    let fd = pidfds.open(pid)?;
    pidfds.send(&fd, Signal::Stop)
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
