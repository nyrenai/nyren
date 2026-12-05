use std::fs;

use anyhow::{Context, Result};
use aya::{
    Btf, Ebpf,
    maps::Array,
    programs::{Lsm, TracePoint},
};
use nyren_common::hooks2::{
    CFG_CRED_UID_OFF, HookEvent, KIND_BPF, KIND_MODULE_LOAD, KIND_PTRACE, KIND_SETUID,
};
use nyren_detect::{Event, EventKind, ProcInfo};

use crate::linux::{cstr, ppid};

const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";

/// The `lsm/bpf` and `lsm/task_fix_setuid` sensors only with the bpf LSM active.
pub fn attach(ebpf: &mut Ebpf, btf: &Btf, lsm: bool) -> Result<()> {
    let uid_off = crate::protect::member_offset(&fs::read(VMLINUX_BTF)?, "cred", "uid")?;
    let mut cfg: Array<_, u32> =
        Array::try_from(ebpf.map_mut("HOOKS2_CFG").context("map HOOKS2_CFG")?)?;
    cfg.set(CFG_CRED_UID_OFF, uid_off, 0)?;
    for (prog, category, name) in [
        ("hooks2_ptrace", "syscalls", "sys_enter_ptrace"),
        ("hooks2_module_load", "module", "module_load"),
    ] {
        let tp: &mut TracePoint = ebpf
            .program_mut(prog)
            .with_context(|| format!("program {prog}"))?
            .try_into()?;
        tp.load()?;
        tp.attach(category, name)?;
    }
    if !lsm {
        eprintln!("nyrend: attached syscalls/sys_enter_ptrace, module/module_load");
        return Ok(());
    }
    for (prog, hook) in [("hooks2_bpf", "bpf"), ("hooks2_setuid", "task_fix_setuid")] {
        let lsm: &mut Lsm = ebpf
            .program_mut(prog)
            .with_context(|| format!("program {prog}"))?
            .try_into()?;
        lsm.load(hook, btf)?;
        lsm.attach()?;
    }
    eprintln!(
        "nyrend: attached syscalls/sys_enter_ptrace, module/module_load, lsm/bpf, lsm/task_fix_setuid (cred.uid at {uid_off})"
    );
    Ok(())
}

pub fn is_hook(kind: u32) -> bool {
    matches!(
        kind,
        KIND_PTRACE | KIND_MODULE_LOAD | KIND_BPF | KIND_SETUID
    )
}

pub fn handle(data: &[u8]) -> Option<Event> {
    if data.len() < size_of::<HookEvent>() {
        return None;
    }
    let ev = unsafe { (data.as_ptr() as *const HookEvent).read_unaligned() };
    if ev.kind == KIND_BPF && ev.pid == std::process::id() {
        return None;
    }
    to_event(&ev)
}

fn to_event(ev: &HookEvent) -> Option<Event> {
    let kind = match ev.kind {
        KIND_PTRACE => EventKind::Ptrace { target_pid: ev.a },
        KIND_MODULE_LOAD => EventKind::ModuleLoad {
            name: cstr(&ev.name),
        },
        KIND_BPF => EventKind::Bpf { cmd: ev.a },
        KIND_SETUID => EventKind::SetUid {
            from: ev.a,
            to: ev.b,
        },
        _ => return None,
    };
    let proc_dir = format!("/proc/{}", ev.pid);
    let cmdline = fs::read(format!("{proc_dir}/cmdline"))
        .map(|b| {
            String::from_utf8_lossy(&b)
                .split('\0')
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let proc = ProcInfo {
        pid: ev.pid,
        ppid: ppid(ev.pid).unwrap_or(0),
        comm: cstr(&ev.comm),
        exe: fs::read_link(format!("{proc_dir}/exe"))
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        uid: ev.uid,
        cmdline,
        ancestry: Vec::new(),
        unit: None,
        system_unit: None,
        start: fs::read_to_string(format!("{proc_dir}/stat"))
            .ok()
            .and_then(|s| nyren_evidence::procinfo::start_ticks(&s)),
    }
    .bound();
    Some(Event {
        ts: ev.ts_ns,
        proc,
        kind,
    })
}
