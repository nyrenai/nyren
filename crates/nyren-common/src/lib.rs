#![no_std]

pub mod hooks2;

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
