use std::{
    collections::HashMap,
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::unix::fs::MetadataExt,
    path::Path,
};

use anyhow::{Context, Result};
use aya::{Ebpf, maps::Array};

use nyren_common::*;
use nyren_detect::{Event, EventKind, ProcInfo, Proto, event::ANCESTRY_MAX};

const AF_INET: u16 = 2;
const SOCK_STREAM: u16 = 1;
const SOCK_DGRAM: u16 = 2;
const O_ACCMODE: u32 = 3;
const O_CREAT: u32 = 0o100;
const O_TRUNC: u32 = 0o1000;
const O_APPEND: u32 = 0o2000;

#[derive(Clone, Default)]
struct Proc {
    ppid: u32,
    comm: String,
    exe: String,
    cmdline: String,
    unit: Option<String>,
    system_unit: Option<String>,
    start: Option<u64>,
}

#[derive(Clone, Default)]
struct CgroupUnits {
    label: Option<String>,
    system_unit: Option<String>,
}

impl CgroupUnits {
    fn from_path(path: &str) -> Self {
        Self {
            label: label_unit(path).map(str::to_owned),
            system_unit: host_unit_of(path),
        }
    }
}

const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Gives the exec program the task_struct offsets it needs to report the parent's tgid.
pub fn configure(ebpf: &mut Ebpf) -> Result<()> {
    let raw = fs::read(VMLINUX_BTF)?;
    let mut cfg: Array<_, u32> =
        Array::try_from(ebpf.map_mut("EXEC_CFG").context("map EXEC_CFG")?)?;
    for (idx, member) in [
        (EXEC_REAL_PARENT_OFF, "real_parent"),
        (EXEC_TGID_OFF, "tgid"),
    ] {
        cfg.set(
            idx,
            crate::protect::member_offset(&raw, "task_struct", member)?,
            0,
        )?;
    }
    Ok(())
}

/// Process table from /proc, kept current by exec and exit events.
#[derive(Default)]
pub struct Table {
    procs: HashMap<u32, Proc>,
    argv: HashMap<u32, Vec<String>>,
    /// cgroup id (its directory's inode) -> its display label and system unit.
    units: HashMap<u64, CgroupUnits>,
}

impl Table {
    pub fn new() -> Self {
        let mut table = Self::default();
        if let Ok(dir) = fs::read_dir("/proc") {
            for entry in dir.flatten() {
                if let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse().ok())
                    && let Some(p) = from_proc(pid)
                {
                    table.procs.insert(pid, p);
                }
            }
        }
        table
    }

    fn get(&mut self, pid: u32) -> Option<Proc> {
        if let Some(p) = self.procs.get(&pid) {
            return Some(p.clone());
        }
        let p = from_proc(pid)?;
        self.procs.insert(pid, p.clone());
        Some(p)
    }

    /// Fills ancestry and units from the table for events decoded outside it.
    pub fn complete(&mut self, mut ev: Event) -> Event {
        if let Some(p) = self.get(ev.proc.pid) {
            ev.proc.ppid = p.ppid;
            ev.proc.unit = p.unit;
            ev.proc.system_unit = p.system_unit;
            ev.proc.start = p.start;
        }
        ev.proc.ancestry = self.ancestry(ev.proc.ppid);
        ev
    }

    fn ancestry(&mut self, mut cur: u32) -> Vec<(u32, String)> {
        let mut ancestry = Vec::new();
        while cur != 0 && ancestry.len() < ANCESTRY_MAX {
            let Some(parent) = self.get(cur) else { break };
            ancestry.push((cur, parent.comm));
            cur = parent.ppid;
        }
        ancestry
    }

    pub fn handle(&mut self, data: &[u8]) -> Option<Event> {
        let h: Header = read(data)?;
        let pid = h.pid;
        let comm = cstr(&h.comm);
        let kind = match h.kind {
            KIND_ARGV => {
                let ev: ArgvEvent = read(data)?;
                let argv = ev.args[..(ev.argc as usize).min(MAX_ARGS)]
                    .iter()
                    .map(|a| cstr(a))
                    .collect();
                self.argv.insert(pid, argv);
                return None;
            }
            KIND_EXEC => {
                let ev: ExecEvent = read(data)?;
                let filename = cstr(&ev.filename);
                let argv = self.argv.remove(&pid).unwrap_or_else(|| proc_cmdline(pid));
                let old = self.get(pid).unwrap_or_default();
                // A short-lived process may be gone from /proc by now: the event's own
                // parent and cgroup place it.
                let ppid = if ev.ppid != 0 { ev.ppid } else { old.ppid };
                // A readable cgroup is authoritative, even when it resolves to no unit (a user
                // session or a container subtree): never inherit a unit from the parent then, or
                // an off-chain container would borrow its runtime's unit (e.g. containerd.service)
                // and its protection. Only a process gone from /proc with no cgroup id at all
                // falls back to what the table and parent remember.
                let units = match proc_cgroup_path(pid) {
                    Some(path) => CgroupUnits::from_path(&path),
                    None if ev.cgroup_id != 0 => self.units_of_cgroup(ev.cgroup_id),
                    // Gone from /proc with no cgroup id: the LABEL may fall back to the parent's
                    // (display parity), but the trust unit is NEVER inherited from a parent — an
                    // untrusted child must not borrow a parent service's expected/freeze status.
                    None => CgroupUnits {
                        label: old.unit.or_else(|| self.get(ppid).and_then(|p| p.unit)),
                        system_unit: None,
                    },
                };
                self.procs.insert(
                    pid,
                    Proc {
                        ppid,
                        comm: comm.clone(),
                        exe: filename.clone(),
                        cmdline: argv.join(" "),
                        unit: units.label,
                        system_unit: units.system_unit,
                        // Exec keeps the start time.
                        start: old.start.or_else(|| proc_start(pid)),
                    },
                );
                EventKind::Exec { filename, argv }
            }
            KIND_EXIT => EventKind::Exit,
            KIND_CONNECT => {
                let ev: ConnectEvent = read(data)?;
                let proto = match ev.sock_type {
                    SOCK_STREAM => Proto::Tcp,
                    SOCK_DGRAM => Proto::Udp,
                    _ => return None,
                };
                let ip = if ev.family == AF_INET {
                    IpAddr::V4(Ipv4Addr::new(
                        ev.addr[0], ev.addr[1], ev.addr[2], ev.addr[3],
                    ))
                } else {
                    IpAddr::V6(Ipv6Addr::from(ev.addr))
                };
                EventKind::Connect {
                    proto,
                    dst: SocketAddr::new(ip, u16::from_be(ev.port)),
                }
            }
            KIND_OPEN => {
                let ev: OpenEvent = read(data)?;
                let path = cstr(&ev.path);
                let write =
                    ev.flags & O_ACCMODE != 0 || ev.flags & (O_CREAT | O_TRUNC | O_APPEND) != 0;
                if path.starts_with("/home/")
                    && !path.contains("/.ssh/")
                    && !path.contains("/systemd/user/")
                {
                    return None;
                }
                if path == "/etc/passwd" && !write {
                    return None;
                }
                EventKind::Open { path, write }
            }
            _ => return None,
        };

        let p = self.get(pid).unwrap_or_else(|| Proc {
            comm: comm.clone(),
            ..Default::default()
        });
        let ancestry = self.ancestry(p.ppid);
        if matches!(kind, EventKind::Exit) {
            self.procs.remove(&pid);
            self.argv.remove(&pid);
        }
        Some(Event {
            ts: h.ts_ns,
            proc: ProcInfo {
                pid,
                ppid: p.ppid,
                comm,
                exe: p.exe,
                uid: h.uid,
                cmdline: p.cmdline,
                ancestry,
                unit: p.unit,
                system_unit: p.system_unit,
                start: p.start,
            }
            .bound(),
            kind,
        })
    }
}

impl Table {
    /// The units of cgroup `id`, by its directory's inode; the tree is walked again on a miss.
    fn units_of_cgroup(&mut self, id: u64) -> CgroupUnits {
        if let Some(u) = self.units.get(&id) {
            return u.clone();
        }
        self.units.clear();
        let root = Path::new(CGROUP_ROOT);
        walk_cgroups(root, root, 0, &mut self.units);
        self.units.entry(id).or_default().clone()
    }
}

/// Records each cgroup directory's display label and system unit from its path under `root`.
fn walk_cgroups(root: &Path, dir: &Path, depth: u32, out: &mut HashMap<u64, CgroupUnits>) {
    if let (Ok(rel), Ok(m)) = (dir.strip_prefix(root), fs::metadata(dir)) {
        let rel = format!("/{}", rel.to_string_lossy());
        out.insert(m.ino(), CgroupUnits::from_path(&rel));
    }
    if depth >= 6 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            walk_cgroups(root, &e.path(), depth + 1, out);
        }
    }
}

fn read<T: Copy>(data: &[u8]) -> Option<T> {
    (data.len() >= size_of::<T>()).then(|| unsafe { (data.as_ptr() as *const T).read_unaligned() })
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn from_proc(pid: u32) -> Option<Proc> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.trim().to_string())
    };
    Some(Proc {
        ppid: field("PPid:")?.parse().ok()?,
        comm: field("Name:")?,
        exe: fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
        cmdline: proc_cmdline(pid).join(" "),
        unit: proc_unit(pid),
        system_unit: proc_system_unit(pid),
        start: proc_start(pid),
    })
}

pub(crate) fn proc_start(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    nyren_evidence::procinfo::start_ticks(&stat)
}

fn proc_cmdline(pid: u32) -> Vec<String> {
    fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| {
            b.split(|&c| c == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// The `0::` cgroup v2 path of `pid`, or `None` if /proc/<pid>/cgroup can't be read (the process
/// is gone). A readable path with no unit is distinct from an unreadable one.
pub(crate) fn proc_cgroup_path(pid: u32) -> Option<String> {
    let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
}

pub(crate) fn proc_unit(pid: u32) -> Option<String> {
    label_unit(&proc_cgroup_path(pid)?).map(str::to_string)
}

/// The recorded host-unit value of a cgroup path: the slice chain down to the outermost unit
/// (`system.slice/nginx.service`, `nyren.slice/nyrend.service`, `machine.slice/c1.slice/x.scope`,
/// `init.scope`), or `None` for a user session (user.slice at any depth) or a unit-less path.
pub(crate) fn host_unit_of(path: &str) -> Option<String> {
    host_unit(path).map(str::to_owned)
}

fn proc_system_unit(pid: u32) -> Option<String> {
    host_unit_of(&proc_cgroup_path(pid)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec_bytes(pid: u32, ppid: u32, comm: &str, file: &str) -> Vec<u8> {
        let mut h = Header {
            kind: KIND_EXEC,
            pid,
            uid: 0,
            _pad: 0,
            ts_ns: 1,
            comm: [0; COMM_LEN],
        };
        h.comm[..comm.len()].copy_from_slice(comm.as_bytes());
        let mut ev = ExecEvent {
            h,
            ppid,
            _pad: 0,
            cgroup_id: 0,
            filename: [0; PATH_LEN],
        };
        ev.filename[..file.len()].copy_from_slice(file.as_bytes());
        // SAFETY: ExecEvent is plain old data.
        unsafe {
            std::slice::from_raw_parts(
                (&ev as *const ExecEvent).cast::<u8>(),
                size_of::<ExecEvent>(),
            )
        }
        .to_vec()
    }

    /// A process already gone from /proc is still placed: parent from the event, unit
    /// from the parent.
    #[test]
    fn exited_child_keeps_parent_and_unit() {
        let mut t = Table::default();
        t.procs.insert(
            4000,
            Proc {
                ppid: 1,
                comm: "nginx".into(),
                unit: Some("harness-svc.service".into()),
                system_unit: Some("system.slice/harness-svc.service".into()),
                ..Proc::default()
            },
        );
        let gone = u32::MAX - 7;
        let ev = t
            .handle(&exec_bytes(gone, 4000, "cat", "/usr/bin/cat"))
            .unwrap();
        assert_eq!(ev.proc.ppid, 4000);
        assert_eq!(ev.proc.unit.as_deref(), Some("harness-svc.service"));
        // The display label falls back to the parent's, but the trust unit is never inherited.
        assert_eq!(ev.proc.system_unit, None);
        assert_eq!(
            ev.proc.ancestry.first().map(|(p, c)| (*p, c.as_str())),
            Some((4000, "nginx"))
        );
    }

    /// walk_cgroups labels each inode exactly as `label_unit` labels the path: a delegated
    /// sub-cgroup under system.slice is attributed to the outermost system unit, and a
    /// user-session subtree keeps its innermost leaf (the label the detector was tuned on).
    #[test]
    fn walk_cgroups_matches_label_unit() {
        let base = std::env::temp_dir().join(format!(
            "nyren-enrich-cg-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let inner = base.join("system.slice/evil.service/nyrend.service/sub");
        fs::create_dir_all(&inner).unwrap();
        let user = base.join("user.slice/user-1000.slice/user@1000.service/app.slice/x.scope");
        fs::create_dir_all(&user).unwrap();
        let mut out = HashMap::new();
        walk_cgroups(&base, &base, 0, &mut out);
        let ino = |p: &Path| fs::metadata(p).unwrap().ino();
        let unit = |p: &Path| out.get(&ino(p)).map(|units| units.label.clone());
        // The delegated impostor sub-cgroup and anything under it stay attributed to evil.service.
        assert_eq!(
            unit(&base.join("system.slice/evil.service")),
            Some(Some("evil.service".to_owned()))
        );
        assert_eq!(
            unit(&base.join("system.slice/evil.service/nyrend.service")),
            Some(Some("evil.service".to_owned()))
        );
        assert_eq!(unit(&inner), Some(Some("evil.service".to_owned())));
        // A slice holds no unit. A user session keeps its innermost leaf (label parity): the
        // app scope for the leaf, the manager's own name for the manager dir.
        assert_eq!(unit(&base.join("system.slice")), Some(None));
        assert_eq!(unit(&user), Some(Some("x.scope".to_owned())));
        assert_eq!(out[&ino(&user)].system_unit, None);
        // The recorded trust/group unit is the top-slice-qualified host unit: the outermost unit
        // under system.slice (the delegated impostor stays evil.service, never nyrend.service).
        assert_eq!(
            out[&ino(&inner)].system_unit.as_deref(),
            Some("system.slice/evil.service")
        );
        assert_eq!(
            unit(&base.join("user.slice/user-1000.slice/user@1000.service")),
            Some(Some("user@1000.service".to_owned()))
        );
        // A host unit in a non-system root-managed slice is qualified by that slice, so it can
        // never share a recorded value (and thus a group/scope) with a same-named user unit.
        let host = base.join("nyren.slice/nyrend.service");
        fs::create_dir_all(&host).unwrap();
        let mut out2 = HashMap::new();
        walk_cgroups(&base, &base, 0, &mut out2);
        assert_eq!(
            out2[&ino(&host)].system_unit.as_deref(),
            Some("nyren.slice/nyrend.service")
        );
        assert_eq!(out2[&ino(&host)].label.as_deref(), Some("nyrend.service"));
        fs::remove_dir_all(&base).unwrap();
    }

    /// Exec keeps the start time already known for the pid; a pid not yet known gets the one
    /// in /proc.
    #[test]
    fn start_time_survives_exec() {
        let mut t = Table::default();
        t.procs.insert(
            4000,
            Proc {
                start: Some(7),
                ..Proc::default()
            },
        );
        let ev = t.handle(&exec_bytes(4000, 1, "sh", "/bin/sh")).unwrap();
        assert_eq!(ev.proc.start, Some(7));

        let me = std::process::id();
        let ev = t.handle(&exec_bytes(me, 1, "sh", "/bin/sh")).unwrap();
        assert!(ev.proc.start.is_some());
        assert_eq!(ev.proc.start, proc_start(me));
    }
}
