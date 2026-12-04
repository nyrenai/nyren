use crate::COMM_LEN;

pub const KIND_PTRACE: u32 = 10;
pub const KIND_MODULE_LOAD: u32 = 11;
pub const KIND_BPF: u32 = 12;
pub const KIND_SETUID: u32 = 13;

pub const NAME_LEN: usize = 64;

/// Slots of the `HOOKS2_CFG` map, filled by the daemon from the running kernel's BTF.
pub const CFG_CRED_UID_OFF: u32 = 0;
pub const CFG_LEN: u32 = 1;

/// Record for the ptrace, module, bpf and setuid hooks. `a`/`b` per kind:
/// ptrace (target pid, request), bpf (cmd, 0), setuid (old uid, new uid).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HookEvent {
    pub kind: u32,
    pub pid: u32,
    pub uid: u32,
    pub a: u32,
    pub ts_ns: u64,
    pub b: u32,
    pub _pad: u32,
    pub comm: [u8; COMM_LEN],
    /// Module name for module loads.
    pub name: [u8; NAME_LEN],
}
