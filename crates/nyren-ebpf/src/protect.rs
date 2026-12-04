use aya_ebpf::{
    helpers::{bpf_get_current_pid_tgid, bpf_get_current_task, bpf_probe_read_kernel},
    macros::{lsm, map},
    maps::{Array, HashMap},
    programs::LsmContext,
};
use nyren_common::{
    CONFIG_ENFORCE, PROTECT_AUX_ID_OFF, PROTECT_CFG_LEN, PROTECT_FD_OFF, PROTECT_FDT_OFF,
    PROTECT_FILES_OFF, PROTECT_LINK_PROG_OFF, PROTECT_MAP_ID_OFF, PROTECT_PRIVATE_OFF, PROTECT_PROG_AUX_OFF,
    PROTECT_TGID_OFF,
};

use crate::CONFIG;

const EPERM: i32 = 1;
const PTRACE_MODE_ATTACH: u32 = 0x02;
const BPF_MAP_UPDATE_ELEM: i32 = 2;
const BPF_MAP_DELETE_ELEM: i32 = 3;
const BPF_MAP_GET_FD_BY_ID: i32 = 14;
const BPF_LINK_UPDATE: i32 = 29;
const BPF_LINK_DETACH: i32 = 34;

#[map]
static PROTECTED: HashMap<u32, u8> = HashMap::with_max_entries(64, 0);

#[map]
static PROTECTED_PROGS: HashMap<u32, u8> = HashMap::with_max_entries(64, 0);

#[map]
static PROTECTED_MAPS: HashMap<u32, u8> = HashMap::with_max_entries(256, 0);

#[map]
static PROTECT_CFG: Array<u32> = Array::with_max_entries(PROTECT_CFG_LEN, 0);

fn enforcing() -> bool {
    CONFIG.get(CONFIG_ENFORCE).copied().unwrap_or(0) != 0
}

fn protected(tgid: u32) -> bool {
    unsafe { PROTECTED.get(&tgid).is_some() }
}

fn current_tgid() -> u32 {
    (bpf_get_current_pid_tgid() >> 32) as u32
}

fn task_tgid(task: *const u8) -> Option<u32> {
    let off = *PROTECT_CFG.get(PROTECT_TGID_OFF)?;
    if off == 0 {
        return None;
    }
    unsafe { bpf_probe_read_kernel(task.add(off as usize) as *const i32) }
        .ok()
        .map(|v| v as u32)
}

#[inline(always)]
fn cfg(idx: u32) -> Option<usize> {
    PROTECT_CFG.get(idx).map(|&v| v as usize)
}

#[inline(always)]
fn read_ptr(base: *const u8, off: u32) -> Option<*const u8> {
    unsafe { bpf_probe_read_kernel(base.add(cfg(off)?) as *const *const u8) }.ok()
}

/// `private_data` of the current task's open file `fd`.
#[inline(always)]
pub(crate) fn fd_private(fd: u32) -> Option<*const u8> {
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let files = read_ptr(task, PROTECT_FILES_OFF)?;
    let fdt = read_ptr(files, PROTECT_FDT_OFF)?;
    let fds = read_ptr(fdt, PROTECT_FD_OFF)?;
    let file =
        unsafe { bpf_probe_read_kernel((fds as *const *const u8).add(fd as usize)) }.ok()?;
    read_ptr(file, PROTECT_PRIVATE_OFF)
}

/// Whether the link behind `fd` runs one of nyrend's programs.
#[inline(always)]
fn our_link(fd: u32) -> bool {
    let Some(link) = fd_private(fd) else {
        return false;
    };
    let Some(prog) = read_ptr(link, PROTECT_LINK_PROG_OFF) else {
        return false;
    };
    let Some(aux) = read_ptr(prog, PROTECT_PROG_AUX_OFF) else {
        return false;
    };
    let Some(off) = cfg(PROTECT_AUX_ID_OFF) else {
        return false;
    };
    let Ok(id) = (unsafe { bpf_probe_read_kernel(aux.add(off) as *const u32) }) else {
        return false;
    };
    unsafe { PROTECTED_PROGS.get(&id).is_some() }
}

#[inline(always)]
fn our_map_id(id: u32) -> bool {
    unsafe { PROTECTED_MAPS.get(&id).is_some() }
}

/// Whether the map behind `fd` is one of nyrend's.
#[inline(always)]
fn our_map(fd: u32) -> bool {
    let Some(map) = fd_private(fd) else {
        return false;
    };
    let Some(off) = cfg(PROTECT_MAP_ID_OFF) else {
        return false;
    };
    match unsafe { bpf_probe_read_kernel(map.add(off) as *const u32) } {
        Ok(id) => our_map_id(id),
        Err(_) => false,
    }
}

/// Denies the target unless the caller is itself protected or the same process.
fn guard_task(task: *const u8) -> i32 {
    if !enforcing() {
        return 0;
    }
    let Some(target) = task_tgid(task) else {
        return 0;
    };
    let me = current_tgid();
    if target == me || !protected(target) || protected(me) {
        return 0;
    }
    -EPERM
}

// int task_kill(struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred)
#[lsm(hook = "task_kill")]
pub fn task_kill(ctx: LsmContext) -> i32 {
    if let Some(count) = crate::LSM_COUNTS.get_ptr_mut(0) {
        unsafe { *count += 1 };
    }
    let ret: i32 = unsafe { ctx.arg(4) };
    if ret != 0 {
        return ret;
    }
    let sig: i32 = unsafe { ctx.arg(2) };
    // systemd (pid 1) stopping nyrend's own unit; nobody else may signal it.
    if sig == 0 || current_tgid() == 1 {
        return 0;
    }
    guard_task(unsafe { ctx.arg(0) })
}

// int ptrace_access_check(struct task_struct *child, unsigned int mode)
#[lsm(hook = "ptrace_access_check")]
pub fn ptrace_access_check(ctx: LsmContext) -> i32 {
    let ret: i32 = unsafe { ctx.arg(2) };
    if ret != 0 {
        return ret;
    }
    let mode: u32 = unsafe { ctx.arg(1) };
    if mode & PTRACE_MODE_ATTACH == 0 {
        return 0;
    }
    guard_task(unsafe { ctx.arg(0) })
}

// int bpf(int cmd, union bpf_attr *attr, unsigned int size)
#[lsm(hook = "bpf")]
pub fn bpf(ctx: LsmContext) -> i32 {
    let ret: i32 = unsafe { ctx.arg(3) };
    if ret != 0 {
        return ret;
    }
    let cmd: i32 = unsafe { ctx.arg(0) };
    if !matches!(
        cmd,
        BPF_MAP_UPDATE_ELEM
            | BPF_MAP_DELETE_ELEM
            | BPF_MAP_GET_FD_BY_ID
            | BPF_LINK_UPDATE
            | BPF_LINK_DETACH
    ) {
        return 0;
    }
    if !enforcing() || protected(current_tgid()) {
        return 0;
    }
    let attr: *const u32 = unsafe { ctx.arg(1) };
    let Ok(first) = (unsafe { bpf_probe_read_kernel(attr) }) else {
        return 0;
    };
    let ours = match cmd {
        BPF_MAP_GET_FD_BY_ID => our_map_id(first),
        BPF_MAP_UPDATE_ELEM | BPF_MAP_DELETE_ELEM => our_map(first),
        _ => our_link(first),
    };
    if ours { -EPERM } else { 0 }
}
