use anyhow::{Context, Result};
use aya::{
    Btf, Ebpf, Pod,
    maps::Array,
    programs::{Lsm, TracePoint},
};
use nyren_common::{PREFIX_LEN, Prefix};

const TRACEPOINTS: &[(&str, &str)] = &[
    ("sched", "sched_process_exit"),
    ("syscalls", "sys_enter_execve"),
    ("syscalls", "sys_enter_execveat"),
    ("syscalls", "sys_enter_openat"),
];

/// The kernel's active LSMs, comma-separated.
pub const LSM_LIST: &str = "/sys/kernel/security/lsm";

/// Whether `bpf` is in the active LSM list; without it BPF-LSM programs attach but never run.
pub fn bpf_lsm_active(list: &str) -> bool {
    list.trim().split(',').any(|l| l == "bpf")
}

/// Paths whose opens the kernel reports; /home/ is narrowed to .ssh and user units in user space.
const SENSITIVE: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/ld.so.preload",
    "/etc/cron",
    "/etc/profile.d/",
    "/etc/systemd/system/",
    "/etc/systemd/user/",
    "/etc/xdg/systemd/user/",
    "/root/.config/systemd/",
    "/var/spool/cron",
    "/root/.ssh/",
    "/home/",
    // nyren's own files (the tamper rule); /etc/systemd/system/ above covers its units.
    "/etc/nyren/",
    "/usr/local/bin/nyrend",
    "/var/lib/nyren/",
    "/etc/default/grub.d/",
];

#[derive(Clone, Copy)]
#[repr(transparent)]
struct PodPrefix(Prefix);
unsafe impl Pod for PodPrefix {}

/// Fills the sensitive-path prefixes and attaches argv, exit, open and connect hooks: connect
/// through `lsm/socket_connect`, or `syscalls/sys_enter_connect` without the bpf LSM.
pub fn attach(ebpf: &mut Ebpf, btf: &Btf, lsm: bool) -> Result<()> {
    let mut prefixes: Array<_, PodPrefix> =
        Array::try_from(ebpf.map_mut("PREFIXES").context("map PREFIXES")?)?;
    for (i, p) in SENSITIVE.iter().enumerate() {
        let mut bytes = [0u8; PREFIX_LEN];
        bytes[..p.len()].copy_from_slice(p.as_bytes());
        let prefix = Prefix {
            len: p.len() as u32,
            bytes,
        };
        prefixes.set(i as u32, PodPrefix(prefix), 0)?;
    }

    for (category, name) in TRACEPOINTS {
        let tp: &mut TracePoint = ebpf
            .program_mut(name)
            .with_context(|| format!("program {name}"))?
            .try_into()?;
        tp.load()?;
        tp.attach(category, name)
            .with_context(|| format!("attach {category}/{name}"))?;
    }
    let connect = if lsm {
        let prog: &mut Lsm = ebpf
            .program_mut("socket_connect")
            .context("program socket_connect")?
            .try_into()?;
        prog.load("socket_connect", btf)?;
        prog.attach().context("attach lsm/socket_connect")?;
        "lsm/socket_connect"
    } else {
        let tp: &mut TracePoint = ebpf
            .program_mut("sys_enter_connect")
            .context("program sys_enter_connect")?
            .try_into()?;
        tp.load()?;
        tp.attach("syscalls", "sys_enter_connect")
            .context("attach syscalls/sys_enter_connect")?;
        "syscalls/sys_enter_connect"
    };
    eprintln!(
        "nyrend: attached {} sensor tracepoints and {connect}",
        TRACEPOINTS.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::bpf_lsm_active;

    #[test]
    fn reads_the_lsm_list() {
        assert!(!bpf_lsm_active(
            "lockdown,capability,landlock,yama,apparmor\n"
        ));
        assert!(bpf_lsm_active(
            "lockdown,capability,landlock,yama,apparmor,bpf\n"
        ));
        assert!(!bpf_lsm_active("bpffs,lockdown"));
        assert!(!bpf_lsm_active(""));
    }
}
