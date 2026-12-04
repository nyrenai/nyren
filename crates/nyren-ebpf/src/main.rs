#![no_std]
#![no_main]

mod exec;
mod file;
mod hooks2;
mod net;
mod protect;

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
    },
    macros::map,
    maps::{Array, PerCpuArray, RingBuf},
    programs::TracePointContext,
};
use nyren_common::{ArgEvent, COMM_LEN, CONFIG_LEN, Header, MAX_PREFIXES, Prefix};

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 22, 0);

#[map]
static CONFIG: Array<u32> = Array::with_max_entries(CONFIG_LEN, 0);

#[map]
static PREFIXES: Array<Prefix> = Array::with_max_entries(MAX_PREFIXES, 0);

#[map]
static LSM_COUNTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
unsafe fn fill(h: *mut Header, kind: u32) {
    unsafe {
        let pid_tgid = bpf_get_current_pid_tgid();
        (*h).kind = kind;
        (*h).pid = (pid_tgid >> 32) as u32;
        (*h).uid = bpf_get_current_uid_gid() as u32;
        (*h)._pad = 0;
        (*h).ts_ns = bpf_ktime_get_ns();
        (*h).comm = bpf_get_current_comm().unwrap_or([0; COMM_LEN]);
    }
}

/// Argument `n` of a `syscalls/sys_enter_*` tracepoint.
#[inline(always)]
fn sys_arg(ctx: &TracePointContext, n: usize) -> u64 {
    unsafe { ctx.read_at::<u64>(16 + 8 * n).unwrap_or(0) }
}

#[inline(always)]
fn emit_args(kind: u32, a: u64, b: u64) {
    if let Some(mut entry) = EVENTS.reserve::<ArgEvent>(0) {
        let ev = entry.as_mut_ptr();
        unsafe {
            fill(core::ptr::addr_of_mut!((*ev).h), kind);
            (*ev).a = a;
            (*ev).b = b;
        }
        entry.submit(0);
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
