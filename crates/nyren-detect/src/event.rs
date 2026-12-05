//! The enriched event the daemon builds from each sensor record.

use std::io::{self, BufRead, Write};
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

pub const CMDLINE_MAX: usize = 512;
pub const ANCESTRY_MAX: usize = 8;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Nanoseconds, monotonic or wall clock as long as one trace uses one.
    pub ts: u64,
    /// The process after the event (for `exec`, the new image).
    pub proc: ProcInfo,
    pub kind: EventKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub exe: String,
    pub uid: u32,
    /// Space-joined argv, at most [`CMDLINE_MAX`] bytes.
    #[serde(default)]
    pub cmdline: String,
    /// Parent first, at most [`ANCESTRY_MAX`] entries.
    #[serde(default)]
    pub ancestry: Vec<(u32, String)>,
    /// The DISPLAY/label unit (`nginx.service`, `session-3.scope`): what the model window, rule
    /// matching, evidence and the console see.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// The recorded host-managed unit (`nyren_common::host_unit`: the slice chain down to the
    /// outermost unit, e.g. `system.slice/nginx.service`, `nyren.slice/nyrend.service`; `None` for a
    /// user session or a unit-less path), recorded at enrich time so trust and the containment
    /// target survive the process's exit. It keys incident grouping and evidence scope as-is;
    /// `nyren_common::system_unit_name` recovers the bare name for name-based trust (core/expected)
    /// and the containment target, which stay confined to genuine `system.slice/` units. Never
    /// derived from the `unit` label string: a user/container unit named like a protected one
    /// carries `None` here and is granted nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_unit: Option<String>,
    /// Start time, field 22 of `/proc/<pid>/stat`: identifies the process across pid reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    Exec { filename: String, argv: Vec<String> },
    Exit,
    Connect { proto: Proto, dst: SocketAddr },
    Open { path: String, write: bool },
    Ptrace { target_pid: u32 },
    ModuleLoad { name: String },
    Bpf { cmd: u32 },
    SetUid { from: u32, to: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lane {
    Process,
    File,
    Network,
    Memory,
}

impl EventKind {
    pub fn lane(&self) -> Lane {
        match self {
            EventKind::Exec { .. } | EventKind::Exit | EventKind::SetUid { .. } => Lane::Process,
            EventKind::Open { .. } => Lane::File,
            EventKind::Connect { .. } => Lane::Network,
            EventKind::Ptrace { .. } | EventKind::ModuleLoad { .. } | EventKind::Bpf { .. } => {
                Lane::Memory
            }
        }
    }
}

impl ProcInfo {
    /// Truncates `cmdline` and `ancestry` to their bounds.
    pub fn bound(mut self) -> Self {
        if self.cmdline.len() > CMDLINE_MAX {
            let mut end = CMDLINE_MAX;
            while !self.cmdline.is_char_boundary(end) {
                end -= 1;
            }
            self.cmdline.truncate(end);
        }
        self.ancestry.truncate(ANCESTRY_MAX);
        self
    }

    pub fn parent_comm(&self) -> Option<&str> {
        self.ancestry.first().map(|(_, c)| c.as_str())
    }

    /// The exe basename, or `comm` when the exe is unknown.
    pub fn name(&self) -> &str {
        match self.exe.rsplit('/').next() {
            Some(n) if !n.is_empty() => n,
            _ => &self.comm,
        }
    }
}

/// Reads JSON-lines events, skipping blank lines.
pub fn read_jsonl(r: impl BufRead) -> io::Result<Vec<Event>> {
    let mut out = Vec::new();
    for line in r.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(&line).map_err(io::Error::other)?);
    }
    Ok(out)
}

pub fn write_jsonl<'a>(
    mut w: impl Write,
    events: impl IntoIterator<Item = &'a Event>,
) -> io::Result<()> {
    for e in events {
        serde_json::to_writer(&mut w, e).map_err(io::Error::other)?;
        w.write_all(b"\n")?;
    }
    Ok(())
}
