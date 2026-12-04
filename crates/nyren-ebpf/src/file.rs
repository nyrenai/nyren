use core::ptr::addr_of_mut;

use aya_ebpf::{
    helpers::bpf_probe_read_user_str_bytes, macros::tracepoint, programs::TracePointContext,
};
use nyren_common::{KIND_OPEN, MAX_PREFIXES, OpenEvent, PATH_LEN, PREFIX_LEN};

use crate::{EVENTS, PREFIXES, fill, sys_arg};

#[tracepoint]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    let Some(mut entry) = EVENTS.reserve::<OpenEvent>(0) else {
        return 0;
    };
    let ev = entry.as_mut_ptr();
    let matched = unsafe {
        let src = sys_arg(&ctx, 1) as *const u8;
        (*ev).flags = sys_arg(&ctx, 2) as u32;
        (*ev)._pad = 0;
        bpf_probe_read_user_str_bytes(src, &mut (*ev).path).is_ok() && matches_prefix(&(*ev).path)
    };
    if matched {
        unsafe { fill(addr_of_mut!((*ev).h), KIND_OPEN) };
        entry.submit(0);
    } else {
        entry.discard(0);
    }
    0
}

#[inline(always)]
fn matches_prefix(path: &[u8; PATH_LEN]) -> bool {
    let mut n = 0u32;
    while n < MAX_PREFIXES {
        if let Some(p) = PREFIXES.get(n) {
            let len = p.len as usize;
            if len > 0 && len <= PREFIX_LEN {
                let mut i = 0usize;
                let mut ok = true;
                while i < PREFIX_LEN {
                    if i < len && path[i] != p.bytes[i] {
                        ok = false;
                    }
                    i += 1;
                }
                if ok {
                    return true;
                }
            }
        }
        n += 1;
    }
    false
}
