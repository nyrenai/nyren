//! The `contain` crate behind the uplink's containment seam.

use std::collections::HashMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};

use nyren_uplink::{Containment, Target, Verdict};

const HOOK_TIMEOUT: Duration = Duration::from_secs(10);

pub struct CrateContain {
    inner: contain::Contain,
    hook: Option<Sender<[String; 3]>>,
    /// The unit each held incident froze, for the hook on its verdict.
    units: HashMap<String, String>,
    /// Where unit cgroups live, to tell a freezable system unit from a bare `.service`/`.scope`
    /// name that is not one (e.g. a user manager under user.slice).
    cgroup_root: PathBuf,
}

impl Default for CrateContain {
    fn default() -> Self {
        Self::new(None)
    }
}

/// Starts the one-at-a-time hook runner thread for `hook` (a thaw never overtakes its freeze).
fn hook_tx(hook: Option<PathBuf>) -> Option<Sender<[String; 3]>> {
    hook.map(|path| {
        let (tx, rx) = channel::<[String; 3]>();
        std::thread::spawn(move || {
            for args in rx {
                run_hook(&path, &args);
            }
        });
        tx
    })
}

impl CrateContain {
    /// `hook`: the profile's `incident_hook`, run after each freeze and verdict on a unit.
    pub fn new(hook: Option<PathBuf>) -> Self {
        let cfg = contain::Config::default();
        let cgroup_root = cfg.cgroup_root.clone();
        CrateContain {
            inner: contain::Contain::new(cfg),
            hook: hook_tx(hook),
            units: HashMap::new(),
            cgroup_root,
        }
    }

    /// Builds the executor and takes back the holds a previous run persisted at `state_path`
    /// (adopt-only, signal-free — see [`contain::Contain::restore`]). Returns the reconcile
    /// report so the daemon can rebuild its incident bookkeeping and re-announce each re-adopted
    /// hold. Re-adopted unit incidents repopulate the hook's unit map so a later verdict's hook
    /// still fires.
    pub fn restore(hook: Option<PathBuf>, state_path: PathBuf) -> (Self, contain::Reconcile) {
        let cfg = contain::Config::default();
        let cgroup_root = cfg.cgroup_root.clone();
        let (inner, report) = contain::Contain::restore(cfg, state_path);
        let mut units = HashMap::new();
        for r in &report.readopted {
            if let Some(unit) = r.targets.first().and_then(|t| t.unit.clone()) {
                units.insert(r.incident.clone(), unit);
            }
        }
        (
            CrateContain {
                inner,
                hook: hook_tx(hook),
                units,
                cgroup_root,
            },
            report,
        )
    }

    /// Resumes/thaws every held and pending target and rewrites the state file (see
    /// [`contain::Contain::release_all`]). For an operator teardown (`nyrend --release-all` /
    /// uninstall.sh) only; a restart never calls it. Fires the thaw hook ONLY for a unit that was
    /// actually released — an incident that FAILED to release is kept in the unit map so the
    /// tamper owner keeps watching it and a rerun can retry. Returns the full result, including
    /// the incidents that could not be released.
    pub fn release_all(&mut self) -> contain::ReleaseAll {
        let res = self.inner.release_all();
        let failed: std::collections::HashSet<String> = res.failed.iter().cloned().collect();
        for (incident, unit) in std::mem::take(&mut self.units) {
            if failed.contains(incident.as_str()) {
                self.units.insert(incident, unit);
            } else {
                self.notify("thaw", &unit, &incident);
            }
        }
        res
    }

    /// Whether a persist has failed since start (so teardown can refuse to delete a stale file when
    /// the on-disk set may not match what was released). Forwards [`contain::Contain::persist_failed`].
    pub fn persist_failed(&self) -> bool {
        self.inner.persist_failed()
    }

    /// A test executor rooted at `cgroup_root` (keeping the default `/proc`), so a unit freeze in
    /// a scratch cgroup tree is recognised by [`unit_mode`]. Tests only.
    #[cfg(test)]
    pub(crate) fn for_test(cgroup_root: PathBuf) -> Self {
        let cfg = contain::Config {
            cgroup_root: cgroup_root.clone(),
            ..contain::Config::default()
        };
        CrateContain {
            inner: contain::Contain::new(cfg),
            hook: None,
            units: HashMap::new(),
            cgroup_root,
        }
    }

    fn notify(&self, event: &str, unit: &str, incident: &str) {
        if let Some(tx) = &self.hook {
            let _ = tx.send([event.into(), unit.into(), incident.into()]);
        }
    }

    /// Whether an executor incident holds `pid` on its own pid (or a pending restart-record is
    /// waiting to re-adopt it) — the resume gate the pipeline consults (under the executor lock)
    /// before resuming a pre-verdict hold.
    pub fn holds_pid(&self, pid: i32) -> bool {
        self.inner.holds_pid(pid)
    }

    /// Whether the executor still holds `incident_id` (see [`contain::Contain::holds_incident`]).
    pub fn holds_incident(&self, incident_id: &str) -> bool {
        self.inner.holds_incident(incident_id)
    }

    /// Tamper re-assert, gated on the executor still holding the incident (see
    /// [`contain::Contain::reassert_freeze`] etc.). Called under the executor lock.
    pub fn reassert_freeze(&self, incident: &str, dir: &Path) -> std::io::Result<bool> {
        self.inner.reassert_freeze(incident, dir)
    }

    pub fn reassert_move(&self, incident: &str, dir: &Path, pid: i32) -> std::io::Result<bool> {
        self.inner.reassert_move(incident, dir, pid)
    }

    pub fn reassert_stop(&self, incident: &str, pid: i32) -> std::io::Result<bool> {
        self.inner.reassert_stop(incident, pid)
    }

    /// Re-checks held records that were pending at startup (target not yet stopped/frozen),
    /// adopting any now held and dropping any past the window. Called each daemon tick. Updates
    /// the hook's unit map for a newly re-adopted unit. Returns the delta to act on and report.
    pub fn retry_pending(&mut self) -> contain::Reconcile {
        let report = self.inner.retry_pending(std::time::Instant::now());
        for r in &report.readopted {
            if let Some(unit) = r.targets.first().and_then(|t| t.unit.clone()) {
                self.units.insert(r.incident.clone(), unit);
            }
        }
        report
    }

    /// Absorbs a related process into an open PID-ONLY incident, holding it on its own pid
    /// (see [`contain::Contain::hold_also`]). Always pid-only: the recorded group is contained
    /// per-process, so a sibling's own unit is never used as a freeze scope here. The daemon
    /// calls this on the local detection path only, never from the network.
    pub fn hold_also(&mut self, incident_id: &str, t: &Target) -> Result<String, String> {
        let t = contain::Target {
            pid: t.pid,
            comm: t.comm.clone(),
            unit: None,
            start: t.start,
        };
        self.inner.hold_also(incident_id, &t).map_err(|e| e.0)
    }
}

/// Runs only a regular file owned by root and not accessible to group or others: the path
/// comes from the local profile, never from the wire.
fn hook_ok(path: &Path) -> Result<(), String> {
    let m = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !path.is_absolute() || !m.is_file() || m.uid() != 0 || m.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{}: must be an absolute path to a regular file owned by root, mode 0700",
            path.display()
        ));
    }
    Ok(())
}

fn run_hook(path: &Path, args: &[String; 3]) {
    let res = hook_ok(path).and_then(|()| {
        let mut child = Command::new(path)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        let start = Instant::now();
        loop {
            match child.try_wait().map_err(|e| e.to_string())? {
                Some(status) if status.success() => return Ok(()),
                Some(status) => return Err(status.to_string()),
                None if start.elapsed() > HOOK_TIMEOUT => {
                    let _ = child.kill(); // one-owner-exempt: self-spawned hook child, not a contained target
                    let _ = child.wait();
                    return Err(format!("killed after {}s", HOOK_TIMEOUT.as_secs()));
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    });
    if let Err(e) = res {
        eprintln!("nyrend: incident hook {} {}: {e}", args[0], args[1]);
    }
}

/// A unit under `system.slice` is frozen as a unit, its whole cgroup (so a fork or a sibling
/// can't resume it and `stop_unit` works later): a `.service`, or a `.scope` such as a
/// container's or `systemd-run --scope`'s. Anything else — a login session's scope, or a unit
/// that lives outside `system.slice` such as a user manager (`user@<uid>.service`) and its
/// workloads — is frozen only by pid. The name alone is not enough: both `.service` and
/// `.scope` must have a cgroup directly under `system.slice`, where `cgroup.freeze` is written.
pub(crate) fn unit_mode(cgroup_root: &Path, unit: &str) -> bool {
    (unit.ends_with(".service") || unit.ends_with(".scope"))
        && !unit.contains('/')
        && cgroup_root.join("system.slice").join(unit).is_dir()
}

fn target(cgroup_root: &Path, t: &Target) -> contain::Target {
    contain::Target {
        pid: t.pid,
        comm: t.comm.clone(),
        // The daemon supplies the resolved freeze unit here.
        unit: t.unit.clone().filter(|u| unit_mode(cgroup_root, u)),
        start: t.start,
    }
}

impl Containment for CrateContain {
    fn freeze(&mut self, incident_id: &str, t: &Target) -> Result<String, String> {
        let t = target(&self.cgroup_root, t);
        let res = self.inner.freeze(incident_id, &t).map_err(|e| e.0);
        if res.is_ok()
            && let Some(unit) = t.unit
        {
            self.notify("freeze", &unit, incident_id);
            self.units.insert(incident_id.into(), unit);
        }
        res
    }

    fn act(
        &mut self,
        incident_id: &str,
        verdict: Verdict,
        t: Option<&Target>,
    ) -> Result<String, String> {
        let (verdict, event) = match verdict {
            Verdict::Thaw => (contain::Verdict::Thaw, "thaw"),
            Verdict::Kill => (contain::Verdict::Kill, "kill"),
            Verdict::StopUnit => (contain::Verdict::StopUnit, "stop_unit"),
        };
        let t = t.map(|t| target(&self.cgroup_root, t));
        let res = self
            .inner
            .act(incident_id, verdict, t.as_ref())
            .map_err(|e| e.0);
        if res.is_ok()
            && let Some(unit) = self
                .units
                .remove(incident_id)
                .or_else(|| t.and_then(|t| t.unit))
        {
            self.notify(event, &unit, incident_id);
        }
        res
    }
}

/// Teardown consistency: restore RE-READS the state file after the pre-restore validator already
/// read it, so a transient error / truncation between the two reads could make restore see less
/// than was validated and silently release a short set. Compare what restore read to what the
/// validator counted; any divergence is an `Err` so `--release-all` fails (non-zero) and uninstall
/// keeps everything, instead of deleting recovery data. (The single-read refactor is v0.1.5.)
pub(crate) fn restore_matches_validation(
    validated_records: usize,
    report: &contain::Reconcile,
) -> Result<(), String> {
    if let Some(aside) = &report.moved_aside {
        return Err(format!(
            "restore moved the state file aside to {} — it read corruption the pre-check did not",
            aside.display()
        ));
    }
    if report.dropped_lines > 0 {
        return Err(format!(
            "restore dropped {} line(s) the pre-check did not",
            report.dropped_lines
        ));
    }
    if report.records_loaded != validated_records {
        return Err(format!(
            "restore read {} record(s), the pre-check validated {}",
            report.records_loaded, validated_records
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_matches_validation_catches_a_divergent_second_read() {
        // Clean match: validator saw 2, restore read 2, nothing moved/dropped -> Ok.
        let ok = contain::Reconcile {
            records_loaded: 2,
            ..Default::default()
        };
        assert!(restore_matches_validation(2, &ok).is_ok());
        // Fewer records on restore's read than validated -> Err (the second read was short).
        let fewer = contain::Reconcile {
            records_loaded: 1,
            ..Default::default()
        };
        assert!(restore_matches_validation(2, &fewer).is_err());
        // Restore moved the file aside (its read hit corruption the pre-check did not) -> Err.
        let aside = contain::Reconcile {
            records_loaded: 0,
            moved_aside: Some(std::path::PathBuf::from(
                "/var/lib/nyren/held.state.corrupt",
            )),
            ..Default::default()
        };
        assert!(restore_matches_validation(2, &aside).is_err());
        // Restore dropped a line the pre-check did not -> Err.
        let dropped = contain::Reconcile {
            records_loaded: 2,
            dropped_lines: 1,
            ..Default::default()
        };
        assert!(restore_matches_validation(2, &dropped).is_err());
    }

    /// Unit (whole-cgroup) mode only when the unit has a cgroup directly under system.slice;
    /// a user manager, a login session scope, or any name without one falls back to pid-only.
    #[test]
    fn unit_mode_only_for_a_system_slice_cgroup() {
        let root = std::env::temp_dir().join(format!(
            "nyrend-unitmode-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sys = root.join("system.slice");
        std::fs::create_dir_all(sys.join("foo.service")).unwrap();
        std::fs::create_dir_all(sys.join("bar.scope")).unwrap();
        assert!(unit_mode(&root, "foo.service"));
        assert!(unit_mode(&root, "bar.scope"));
        // No cgroup under system.slice: user manager, login session, unknown name, or a path.
        assert!(!unit_mode(&root, "user@1000.service"));
        assert!(!unit_mode(&root, "session-3.scope"));
        assert!(!unit_mode(&root, "nope.service"));
        assert!(!unit_mode(&root, "a/b.service"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn hook_must_be_root_owned_and_private() {
        let dir = std::env::temp_dir().join(format!("nyrend-hook-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("hook");
        std::fs::write(&f, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = std::fs::metadata(&f).unwrap().uid() == 0;
        assert_eq!(hook_ok(&f).is_ok(), root);
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(hook_ok(&f).is_err());
        assert!(hook_ok(Path::new("hook")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A pid-only target is frozen only while its pid still holds the process that was flagged.
    #[test]
    fn pid_only_freeze_checks_the_start_time() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id();
        let start = crate::enrich::proc_start(pid).unwrap();
        let t = |start| Target {
            pid: Some(pid as i32),
            comm: Some("sleep".into()),
            unit: None,
            start: Some(start),
        };
        let mut c = CrateContain::new(None);
        let refused = c.freeze("inc-reused", &t(start + 1)).unwrap_err();
        assert!(refused.contains("pid reuse"), "{refused}");
        c.freeze("inc-same", &t(start)).unwrap();
        c.act("inc-same", Verdict::Kill, None).unwrap();
        let _ = child.wait();
    }

    /// The flagged process exits and its pid goes to another one before the freeze: the start
    /// time the event carried refuses it, where the comm alone would freeze the newcomer.
    #[test]
    #[ignore = "root on Linux: reuses a pid through ns_last_pid"]
    fn a_pid_reused_after_the_event_is_not_frozen() {
        let mut flagged = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = flagged.id();
        let ev = crate::enrich::Table::default().complete(nyren_detect::Event {
            ts: 1,
            proc: nyren_detect::ProcInfo {
                pid,
                ppid: 0,
                comm: "sleep".into(),
                exe: String::new(),
                uid: 0,
                cmdline: String::new(),
                ancestry: Vec::new(),
                unit: None,
                system_unit: None,
                start: None,
            },
            kind: nyren_detect::EventKind::Exit,
        });
        assert!(ev.proc.start.is_some());
        // The start time counts clock ticks (10 ms): a newcomer started within the flagged
        // process's own tick would match it.
        std::thread::sleep(Duration::from_millis(50));
        flagged.kill().unwrap();
        flagged.wait().unwrap();
        let mut newcomer = (0..1000)
            .find_map(|_| {
                std::fs::write("/proc/sys/kernel/ns_last_pid", (pid - 1).to_string()).unwrap();
                let mut c = Command::new("sleep").arg("30").spawn().unwrap();
                if c.id() == pid {
                    return Some(c);
                }
                let _ = c.kill();
                let _ = c.wait();
                None
            })
            .expect("pid reused");
        let execd = Instant::now();
        while std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default() != "sleep\n"
        {
            assert!(execd.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(5));
        }
        let t = |start| Target {
            pid: Some(pid as i32),
            comm: Some("sleep".into()),
            unit: None,
            start,
        };
        let mut c = CrateContain::new(None);
        let refused = c.freeze("inc-flagged", &t(ev.proc.start));
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let comm_only = c.freeze("inc-comm-only", &t(None));
        let _ = newcomer.kill();
        let _ = newcomer.wait();
        assert!(
            refused.as_ref().is_err_and(|e| e.contains("pid reuse")),
            "{refused:?}"
        );
        assert!(
            !stat.rsplit_once(") ").unwrap().1.starts_with('T'),
            "{stat}"
        );
        assert!(comm_only.is_ok(), "{comm_only:?}");
    }

    #[test]
    #[ignore = "root on Linux with systemd: freezes a scratch unit"]
    fn hook_runs_after_freeze_and_verdicts() {
        let unit = format!("nyrend-hook-test-{}.service", std::process::id());
        let dir = std::env::temp_dir().join(format!("nyrend-hook-run-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (hook, log) = (dir.join("hook"), dir.join("log"));
        std::fs::write(
            &hook,
            format!("#!/bin/sh\necho \"$@\" >> {}\n", log.display()),
        )
        .unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o700)).unwrap();
        let ok = Command::new("systemd-run")
            .args(["--unit", &unit, "--quiet", "sleep", "300"])
            .status()
            .unwrap();
        assert!(ok.success());
        let pid: i32 = String::from_utf8(
            Command::new("systemctl")
                .args(["show", "-P", "MainPID", &unit])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .parse()
        .unwrap();
        let t = Target {
            pid: Some(pid),
            comm: Some("sleep".into()),
            unit: Some(unit.clone()),
            start: None,
        };
        let mut c = CrateContain::new(Some(hook));
        c.freeze("inc-a", &t).unwrap();
        c.act("inc-a", Verdict::Thaw, None).unwrap();
        c.freeze("inc-b", &t).unwrap();
        c.act("inc-b", Verdict::Kill, None).unwrap();
        let want = format!(
            "freeze {unit} inc-a\nthaw {unit} inc-a\nfreeze {unit} inc-b\nkill {unit} inc-b\n"
        );
        let start = Instant::now();
        while std::fs::read_to_string(&log).unwrap_or_default() != want {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "hook log: {:?}",
                std::fs::read_to_string(&log)
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = Command::new("systemctl").args(["stop", &unit]).status();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
