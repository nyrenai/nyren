use core::ptr::addr_of_mut;

use aya_ebpf::{
    helpers::{bpf_probe_read_kernel, bpf_probe_read_user},
    macros::{lsm, tracepoint},
    programs::{LsmContext, TracePointContext},
};
use nyren_common::{ConnectEvent, KIND_CONNECT};

use crate::{EVENTS, fill, sys_arg};

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// Reads a `struct sockaddr` with `read` (kernel or user memory) and emits a connect event.
#[inline(always)]
unsafe fn emit(addr: *const u8, sock_type: u16, kernel: bool) {
    unsafe {
        let rd16 = |p: *const u8| -> u16 {
            if kernel {
                bpf_probe_read_kernel(p as *const u16).unwrap_or(0)
            } else {
                bpf_probe_read_user(p as *const u16).unwrap_or(0)
            }
        };
        let family = rd16(addr);
        if family != AF_INET && family != AF_INET6 {
            return;
        }
        let Some(mut entry) = EVENTS.reserve::<ConnectEvent>(0) else {
            return;
        };
        let ev = entry.as_mut_ptr();
        fill(addr_of_mut!((*ev).h), KIND_CONNECT);
        (*ev).family = family;
        (*ev).sock_type = sock_type;
        (*ev).port = rd16(addr.add(2));
        (*ev)._pad = 0;
        let mut ip = [0u8; 16];
        if family == AF_INET {
            let p = addr.add(4) as *const [u8; 4];
            let v4 = if kernel {
                bpf_probe_read_kernel(p)
            } else {
                bpf_probe_read_user(p)
            };
            ip[..4].copy_from_slice(&v4.unwrap_or([0; 4]));
        } else {
            let p = addr.add(8) as *const [u8; 16];
            ip = if kernel {
                bpf_probe_read_kernel(p)
            } else {
                bpf_probe_read_user(p)
            }
            .unwrap_or([0; 16]);
        }
        (*ev).addr = ip;
        entry.submit(0);
    }
}

#[lsm(hook = "socket_connect")]
pub fn socket_connect(ctx: LsmContext) -> i32 {
    unsafe {
        let sock: *const u8 = ctx.arg(0);
        let addr: *const u8 = ctx.arg(1);
        // struct socket { socket_state state; short type; ... }
        let sock_type = bpf_probe_read_kernel(sock.add(4) as *const u16).unwrap_or(0);
        emit(addr, sock_type, true);
    }
    0
}

/// Without the bpf LSM: `connect(fd, uservaddr, addrlen)` on entry, the socket's type read
/// through the fd table (`file->private_data` is the `struct socket`).
#[tracepoint]
pub fn sys_enter_connect(ctx: TracePointContext) -> u32 {
    let fd = sys_arg(&ctx, 0) as u32;
    let addr = sys_arg(&ctx, 1) as *const u8;
    unsafe {
        let sock_type = crate::protect::fd_private(fd)
            .and_then(|s| bpf_probe_read_kernel(s.add(4) as *const u16).ok())
            .unwrap_or(0);
        emit(addr, sock_type, false);
    }
    0
}
