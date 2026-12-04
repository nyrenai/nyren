use aya_ebpf::{
    EbpfContext,
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
        bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes,
    },
    macros::{lsm, map, tracepoint},
    maps::Array,
    programs::{LsmContext, TracePointContext},
};
use nyren_common::hooks2::{
    CFG_CRED_UID_OFF, CFG_LEN, HookEvent, KIND_BPF, KIND_MODULE_LOAD, KIND_PTRACE, KIND_SETUID,
};

use crate::EVENTS;

const PTRACE_ATTACH: u64 = 16;
const PTRACE_SEIZE: u64 = 0x4206;
#[map]
static HOOKS2_CFG: Array<u32> = Array::with_max_entries(CFG_LEN, 0);

#[inline(always)]
fn emit(kind: u32, a: u32, b: u32, fill: impl FnOnce(&mut HookEvent)) {
    let Some(mut entry) = EVENTS.reserve::<HookEvent>(0) else {
        return;
    };
    let ev = unsafe { &mut *entry.as_mut_ptr() };
    ev.kind = kind;
    ev.pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    ev.uid = bpf_get_current_uid_gid() as u32;
    ev.a = a;
    ev.b = b;
    ev._pad = 0;
    ev.ts_ns = unsafe { bpf_ktime_get_ns() };
    ev.comm = bpf_get_current_comm().unwrap_or([0; 16]);
    ev.name[0] = 0;
    fill(ev);
    entry.submit(0);
}

#[tracepoint]
pub fn hooks2_ptrace(ctx: TracePointContext) -> u32 {
    let request: u64 = unsafe { ctx.read_at(16) }.unwrap_or(0);
    if request != PTRACE_ATTACH && request != PTRACE_SEIZE {
        return 0;
    }
    let target: u64 = unsafe { ctx.read_at(24) }.unwrap_or(0);
    emit(KIND_PTRACE, target as u32, request as u32, |_| {});
    0
}

#[tracepoint]
pub fn hooks2_module_load(ctx: TracePointContext) -> u32 {
    // __data_loc char[] name at offset 12: low 16 bits offset, high 16 bits length.
    let loc: u32 = unsafe { ctx.read_at(12) }.unwrap_or(0);
    emit(KIND_MODULE_LOAD, 0, 0, |ev| unsafe {
        let src = (ctx.as_ptr() as *const u8).add((loc & 0xffff) as usize);
        if bpf_probe_read_kernel_str_bytes(src, &mut ev.name).is_err() {
            ev.name[0] = 0;
        }
    });
    0
}

#[lsm(hook = "bpf")]
pub fn hooks2_bpf(ctx: LsmContext) -> i32 {
    let cmd: i32 = unsafe { ctx.arg(0) };
    emit(KIND_BPF, cmd as u32, 0, |_| {});
    0
}

#[lsm(hook = "task_fix_setuid")]
pub fn hooks2_setuid(ctx: LsmContext) -> i32 {
    let new: *const u8 = unsafe { ctx.arg(0) };
    let old: *const u8 = unsafe { ctx.arg(1) };
    // Offset of `cred.uid`, resolved from this kernel's BTF by the daemon.
    let off = match HOOKS2_CFG.get(CFG_CRED_UID_OFF) {
        Some(&off) if off != 0 => off as usize,
        _ => return 0,
    };
    let new_uid = unsafe { bpf_probe_read_kernel(new.add(off) as *const u32) }.unwrap_or(u32::MAX);
    let old_uid = unsafe { bpf_probe_read_kernel(old.add(off) as *const u32) }.unwrap_or(0);
    if new_uid == 0 && old_uid != 0 {
        emit(KIND_SETUID, old_uid, new_uid, |_| {});
    }
    0
}
