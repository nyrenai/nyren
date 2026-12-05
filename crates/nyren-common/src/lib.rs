#![no_std]

pub mod hooks2;

/// The OUTERMOST `.service`/`.scope` of a cgroup v2 path reached through a chain of `.slice`s
/// from the root (`/init.scope`, `/system.slice/foo.service`, `/nyren.slice/nyrend.service`,
/// `/user.slice/user-1000.slice/user@1000.service`). Everything below the first unit is that
/// unit's own subtree, whose sub-cgroup names a `Delegate=yes` service chooses freely; the scan
/// stops with `None` at any component that is neither a slice nor a unit (a cgroupfs-driver
/// container like `/docker/<id>`, a build step). So an inner `sshd.scope` or `nyrend.service`
/// never makes a process belong to `sshd` or `nyrend`, and a user service resolves to its
/// manager `user@<uid>.service`, never to an inner name. This is the root-managed unit that
/// `contain` judges and protects: a user or container cannot forge one (only root creates
/// slices and the units directly under them).
pub fn cgroup_unit(path: &str) -> Option<&str> {
    for c in path.split('/').filter(|c| !c.is_empty()) {
        if c.ends_with(".service") || c.ends_with(".scope") {
            return Some(c);
        }
        if !c.ends_with(".slice") {
            return None;
        }
    }
    None
}

/// The genuine `system.slice` unit NAME a process belongs to — the outermost `.service`/`.scope`
/// directly under `/system.slice/` (reached through its `.slice` chain), or `None` for anything
/// else — a user session, a user manager's workload, `machine.slice`, `init.scope`, or a container
/// subtree. It is the bare name (`cron.service`), used for the display [`label_unit`] and for
/// resolving a live pid's trust name; the RECORDED field holds the top-slice-qualified
/// [`host_unit`] instead, from which [`system_unit_name`] recovers exactly this name for a
/// `system.slice` unit. Name-based "core/expected" trust is granted only to a genuine `system.slice`
/// unit, so a user-session or container unit named like a protected one gets none.
pub fn system_unit(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/system.slice/")?;
    for c in rest.split('/').filter(|c| !c.is_empty()) {
        if c.ends_with(".service") || c.ends_with(".scope") {
            return Some(c);
        }
        if !c.ends_with(".slice") {
            return None;
        }
    }
    None
}

/// The host-managed unit of a cgroup v2 path, for the RECORDED trust/containment/grouping field.
/// The value is the slice chain from the root down to and INCLUDING the outermost unit, verbatim:
/// `system.slice/nginx.service`, `system.slice/system-getty.slice/getty@tty1.service`,
/// `nyren.slice/nyrend.service`, `machine.slice/c1.slice/machine-vm.scope`, `init.scope`. Keeping
/// the whole chain (not just the top slice) means two sibling delegated sub-slices with the same
/// unit name — `machine.slice/a.slice/x.service` vs `machine.slice/b.slice/x.service`, or a
/// container's `machine.slice/x.scope` vs a sub-slice's `machine.slice/c.slice/x.scope` — never
/// share a grouping root or an evidence scope.
///
/// A user or container cannot forge a value that collides with a host service's: only root creates
/// the root-level slices, and `user.slice` at ANY depth (a user session, a user manager, or a
/// delegated subtree that names a sub-cgroup `user.slice`) is user-controlled, so it resolves to
/// `None` → `nonsys:<label>`. This is what keeps a user `nyrend.service` (`None`) from sharing a
/// root with the host's `nyren.slice/nyrend.service`. The scan stops with `None` at any component
/// that is neither a slice nor a unit (a cgroupfs container `/docker/<id>`, a build step). Only a
/// value whose TOP slice is `system.slice` is a genuine system unit eligible for name-based trust
/// and the containment target ([`system_unit_name`]).
pub fn host_unit(path: &str) -> Option<&str> {
    let body = path.trim_start_matches('/');
    let mut offset = 0; // start byte of the current component within `body`
    for c in body.split('/') {
        if !c.is_empty() {
            if c == "user.slice" {
                return None;
            }
            if c.ends_with(".service") || c.ends_with(".scope") {
                return Some(&body[..offset + c.len()]);
            }
            if !c.ends_with(".slice") {
                return None;
            }
        }
        offset += c.len() + 1; // the component and its '/' separator
    }
    None
}

/// The `system.slice` unit NAME from a recorded [`host_unit`] value (`cron.service` from
/// `system.slice/cron.service`, `getty@tty1.service` from a template sub-slice), or `None` when the
/// value's top slice is not `system.slice` (`nyren.slice/...`, `init.scope`, `machine.slice/...`, a
/// container scope). It is the only form used for name-based core/expected trust, a host unit-file
/// lookup, AND the containment unit target (a bare name with no `/`, which `unit_mode` validates
/// against `/system.slice/` alone — so a non-`system.slice` unit is never trusted nor frozen by
/// name, it falls to a pid-only hold). Equivalent to resolving `system_unit` from the live path.
pub fn system_unit_name(host_unit_value: &str) -> Option<&str> {
    if host_unit_value.split('/').next()? != "system.slice" {
        return None;
    }
    cgroup_unit(host_unit_value)
}

/// The unit a process is LABELLED with for display, evidence, the model's window text and rule
/// matching: the system unit when there is one ([`system_unit`], the outermost unit under
/// /system.slice/, which closes the delegated-impostor case), otherwise the INNERMOST
/// `.service`/`.scope` of the path — a login session's `session-N.scope`, a user app's scope, a
/// container's scope — exactly as before, so the detector's trained inputs do not shift. This is
/// a label only: trust (`system_unit`) and protection/freezing (`cgroup_unit`) are decided from
/// the path, never from this string, so a user or container unit named like a protected one is
/// shown as-is but granted nothing.
pub fn label_unit(path: &str) -> Option<&str> {
    system_unit(path).or_else(|| {
        path.rsplit('/')
            .find(|c| c.ends_with(".service") || c.ends_with(".scope"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_unit_is_the_slice_chain_to_the_outermost_unit() {
        let q = host_unit;
        // The whole slice chain down to the outermost unit; a delegated subtree stops at the
        // outermost unit, not its leaf.
        assert_eq!(
            q("/system.slice/nginx.service"),
            Some("system.slice/nginx.service")
        );
        assert_eq!(
            q("/system.slice/evil.service/nyrend.service/sub"),
            Some("system.slice/evil.service")
        );
        assert_eq!(
            q("/system.slice/system-getty.slice/getty@tty1.service"),
            Some("system.slice/system-getty.slice/getty@tty1.service")
        );
        assert_eq!(
            q("/nyren.slice/nyrend.service"),
            Some("nyren.slice/nyrend.service")
        );
        assert_eq!(q("/init.scope"), Some("init.scope"));
        assert_eq!(
            q("/machine.slice/docker-abc.scope"),
            Some("machine.slice/docker-abc.scope")
        );
        assert_eq!(
            q("/kubepods.slice/kubepods-podX.slice/cri-containerd-abc.scope"),
            Some("kubepods.slice/kubepods-podX.slice/cri-containerd-abc.scope")
        );
        // Sibling delegated sub-slices with the same unit name stay distinct (no collapse), and a
        // direct unit under the top slice differs from one under a sub-slice.
        assert_ne!(
            q("/machine.slice/a.slice/x.service"),
            q("/machine.slice/b.slice/x.service")
        );
        assert_ne!(
            q("/machine.slice/x.service"),
            q("/machine.slice/c.slice/x.service")
        );
        // A user cannot forge a root-managed value: user.slice at ANY depth (a session, the user
        // manager, or a delegated subtree naming a sub-cgroup user.slice) resolves to None, as does
        // a unit-less cgroupfs container path and the root.
        assert_eq!(
            q("/user.slice/user-1000.slice/user@1000.service/app.slice/sshd.service"),
            None
        );
        assert_eq!(q("/user.slice/user-1000.slice/session-3.scope"), None);
        assert_eq!(
            q("/machine.slice/c1.slice/user.slice/user@1000.service"),
            None
        );
        assert_eq!(q("/custom.slice/user.slice/worker.service"), None);
        assert_eq!(
            q("/custom.slice/worker.service"),
            Some("custom.slice/worker.service")
        );
        assert_eq!(q("/docker/abc123"), None);
        assert_eq!(q("/"), None);
    }

    #[test]
    fn trust_name_is_only_a_system_slice_unit() {
        // Only a value whose top slice is system.slice yields a trust name — the outermost unit,
        // even through a template sub-slice. It is also the only valid containment target, so a
        // non-system.slice unit is never trusted nor frozen by name.
        assert_eq!(
            system_unit_name("system.slice/cron.service"),
            Some("cron.service")
        );
        assert_eq!(
            system_unit_name("system.slice/system-getty.slice/getty@tty1.service"),
            Some("getty@tty1.service")
        );
        assert_eq!(system_unit_name("nyren.slice/nyrend.service"), None);
        assert_eq!(system_unit_name("init.scope"), None);
        assert_eq!(system_unit_name("machine.slice/docker-abc.scope"), None);
        assert_eq!(system_unit_name("machine.slice/c1.slice/x.service"), None);
    }
}

pub const COMM_LEN: usize = 16;
pub const PATH_LEN: usize = 256;
pub const ARG_LEN: usize = 64;
pub const MAX_ARGS: usize = 8;
pub const PREFIX_LEN: usize = 32;
pub const MAX_PREFIXES: u32 = 24;

pub const KIND_EXEC: u32 = 1;
pub const KIND_ARGV: u32 = 2;
pub const KIND_EXIT: u32 = 3;
pub const KIND_CONNECT: u32 = 4;
pub const KIND_OPEN: u32 = 5;

pub const CONFIG_ENFORCE: u32 = 0;
pub const CONFIG_LEN: u32 = 1;

/// `EXEC_CFG`: byte offsets in task_struct, from BTF, to read the parent's tgid at exec.
pub const EXEC_REAL_PARENT_OFF: u32 = 0;
pub const EXEC_TGID_OFF: u32 = 1;
pub const EXEC_CFG_LEN: u32 = 2;

pub const PROTECT_TGID_OFF: u32 = 0;
pub const PROTECT_FILES_OFF: u32 = 1;
pub const PROTECT_FDT_OFF: u32 = 2;
pub const PROTECT_FD_OFF: u32 = 3;
pub const PROTECT_PRIVATE_OFF: u32 = 4;
pub const PROTECT_LINK_PROG_OFF: u32 = 5;
pub const PROTECT_PROG_AUX_OFF: u32 = 6;
pub const PROTECT_AUX_ID_OFF: u32 = 7;
pub const PROTECT_MAP_ID_OFF: u32 = 8;
pub const PROTECT_CFG_LEN: u32 = 9;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Header {
    pub kind: u32,
    pub pid: u32,
    pub uid: u32,
    pub _pad: u32,
    pub ts_ns: u64,
    pub comm: [u8; COMM_LEN],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecEvent {
    pub h: Header,
    /// The parent's tgid at exec (0 if unknown): the process may be gone before user space reads /proc.
    pub ppid: u32,
    pub _pad: u32,
    /// cgroup v2 id (the cgroup directory's inode) at exec.
    pub cgroup_id: u64,
    pub filename: [u8; PATH_LEN],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ArgvEvent {
    pub h: Header,
    pub argc: u32,
    pub _pad: u32,
    pub args: [[u8; ARG_LEN]; MAX_ARGS],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnectEvent {
    pub h: Header,
    pub family: u16,
    pub sock_type: u16,
    /// Network byte order.
    pub port: u16,
    pub _pad: u16,
    pub addr: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenEvent {
    pub h: Header,
    pub flags: u32,
    pub _pad: u32,
    pub path: [u8; PATH_LEN],
}

/// Events whose payload is up to two integers (exit).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ArgEvent {
    pub h: Header,
    pub a: u64,
    pub b: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Prefix {
    pub len: u32,
    pub bytes: [u8; PREFIX_LEN],
}
