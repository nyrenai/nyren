use core::ptr::addr_of_mut;

use aya_ebpf::{
    EbpfContext,
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes, bpf_probe_read_user,
        bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::Array,
    programs::TracePointContext,
};
use nyren_common::{
    ArgvEvent, EXEC_CFG_LEN, EXEC_REAL_PARENT_OFF, EXEC_TGID_OFF, ExecEvent, KIND_ARGV, KIND_EXEC,
    KIND_EXIT, MAX_ARGS,
};

use crate::{EVENTS, emit_args, fill, sys_arg};

#[map]
static EXEC_CFG: Array<u32> = Array::with_max_entries(EXEC_CFG_LEN, 0);

/// current->real_parent->tgid, or 0 before user space set the offsets.
#[inline(always)]
fn parent_tgid() -> u32 {
    let (Some(&parent_off), Some(&tgid_off)) =
        (EXEC_CFG.get(EXEC_REAL_PARENT_OFF), EXEC_CFG.get(EXEC_TGID_OFF))
    else {
        return 0;
    };
    if tgid_off == 0 {
        return 0;
    }
    unsafe {
        let task = bpf_get_current_task() as *const u8;
        let Ok(parent) =
            bpf_probe_read_kernel(task.add(parent_off as usize) as *const *const u8)
        else {
            return 0;
        };
        bpf_probe_read_kernel(parent.add(tgid_off as usize) as *const u32).unwrap_or(0)
    }
}

#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    let Some(mut entry) = EVENTS.reserve::<ExecEvent>(0) else {
        return 0;
    };
    let ev = entry.as_mut_ptr();
    unsafe {
        fill(addr_of_mut!((*ev).h), KIND_EXEC);
        (*ev).ppid = parent_tgid();
        (*ev)._pad = 0;
        (*ev).cgroup_id = bpf_get_current_cgroup_id();
        // __data_loc char[] filename: low 16 bits offset, high 16 bits length.
        let loc: u32 = ctx.read_at(8).unwrap_or(0);
        let src = (ctx.as_ptr() as *const u8).add((loc & 0xffff) as usize);
        if bpf_probe_read_kernel_str_bytes(src, &mut (*ev).filename).is_err() {
            (*ev).filename[0] = 0;
        }
    }
    entry.submit(0);
    0
}

fn emit_argv(argv: *const *const u8) {
    let Some(mut entry) = EVENTS.reserve::<ArgvEvent>(0) else {
        return;
    };
    let ev = entry.as_mut_ptr();
    unsafe {
        fill(addr_of_mut!((*ev).h), KIND_ARGV);
        (*ev)._pad = 0;
        let mut argc = 0u32;
        let mut i = 0usize;
        while i < MAX_ARGS {
            (*ev).args[i][0] = 0;
            if argc as usize == i {
                let arg = bpf_probe_read_user(argv.add(i)).unwrap_or(core::ptr::null());
                if !arg.is_null() && bpf_probe_read_user_str_bytes(arg, &mut (*ev).args[i]).is_ok()
                {
                    argc += 1;
                }
            }
            i += 1;
        }
        (*ev).argc = argc;
    }
    entry.submit(0);
}

#[tracepoint]
pub fn sys_enter_execve(ctx: TracePointContext) -> u32 {
    emit_argv(sys_arg(&ctx, 1) as *const *const u8);
    0
}

#[tracepoint]
pub fn sys_enter_execveat(ctx: TracePointContext) -> u32 {
    emit_argv(sys_arg(&ctx, 2) as *const *const u8);
    0
}

#[tracepoint]
pub fn sched_process_exit(_ctx: TracePointContext) -> u32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    if pid_tgid as u32 == (pid_tgid >> 32) as u32 {
        emit_args(KIND_EXIT, 0, 0);
    }
    0
}
