//! The bounded evidence excerpt attached to `anomaly_detected` and `contained`.

use serde::{Deserialize, Serialize};

pub mod limits {
    pub const PROCESS_TREE: usize = 8;
    pub const ARGV: usize = 8;
    pub const ARG_BYTES: usize = 256;
    pub const FILES: usize = 32;
    pub const NETWORK: usize = 32;
    pub const ACTIONS: usize = 8;
    pub const STRING_BYTES: usize = 512;
    pub const TRACE_BYTES: usize = 16 * 1024;
}

const LAST_RESORT_STRING_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Trace {
    /// Root-most first, the target last.
    #[serde(default)]
    pub process_tree: Vec<ProcNode>,
    pub trigger: Trigger,
    #[serde(default)]
    pub files: Vec<FileAccess>,
    #[serde(default)]
    pub network: Vec<NetConn>,
    #[serde(default)]
    pub actions: Vec<Action>,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProcNode {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub exe: String,
    #[serde(default)]
    pub argv: Vec<String>,
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Trigger {
    pub syscall: String,
    /// RFC 3339.
    pub ts: String,
    pub pid: u32,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAccess {
    pub path: String,
    pub op: FileOp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOp {
    Read,
    Write,
    Exec,
    Unlink,
    Chmod,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetConn {
    pub proto: Proto,
    /// `ip:port`.
    pub dst: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    pub action: String,
    pub target: String,
    pub ok: bool,
    /// RFC 3339.
    pub ts: String,
}

impl Trace {
    /// Cuts the trace to the wire bounds and sets `truncated` if anything was cut.
    ///
    /// Lists keep their head, except the process tree, which keeps its tail (the target).
    /// If the serialized trace is still over [`limits::TRACE_BYTES`], entries are dropped
    /// from the tails of `files` and `network`, then from the root of the process tree,
    /// then from the tail of `actions`, then the target's argv is cleared, and as a last
    /// resort every string is cut to 64 bytes.
    #[must_use]
    pub fn bounded(mut self) -> Trace {
        let mut cut = false;

        if self.process_tree.len() > limits::PROCESS_TREE {
            let excess = self.process_tree.len() - limits::PROCESS_TREE;
            self.process_tree.drain(..excess);
            cut = true;
        }
        cut |= truncate_vec(&mut self.files, limits::FILES);
        cut |= truncate_vec(&mut self.network, limits::NETWORK);
        cut |= truncate_vec(&mut self.actions, limits::ACTIONS);
        for p in &mut self.process_tree {
            cut |= truncate_vec(&mut p.argv, limits::ARGV);
            for a in &mut p.argv {
                cut |= truncate_str(a, limits::ARG_BYTES);
            }
        }
        cut |= self.cut_strings(limits::STRING_BYTES);

        // `truncated` must be accounted for in the size, so set it before measuring.
        self.truncated |= cut;
        let mut shrunk = false;
        while self.serialized_len() > limits::TRACE_BYTES {
            self.truncated = true;
            if !self.files.is_empty() || !self.network.is_empty() {
                if self.files.len() >= self.network.len() {
                    self.files.pop();
                } else {
                    self.network.pop();
                }
            } else if self.process_tree.len() > 1 {
                self.process_tree.remove(0);
            } else if !self.actions.is_empty() {
                self.actions.pop();
            } else if let Some(p) = self.process_tree.last_mut().filter(|p| !p.argv.is_empty()) {
                p.argv.clear();
            } else if !shrunk {
                // Only reachable with strings full of characters JSON escapes.
                self.cut_strings(LAST_RESORT_STRING_BYTES);
                shrunk = true;
            } else {
                break;
            }
        }
        self
    }

    fn cut_strings(&mut self, max: usize) -> bool {
        let mut cut = false;
        for p in &mut self.process_tree {
            for a in &mut p.argv {
                cut |= truncate_str(a, max);
            }
            cut |= truncate_str(&mut p.comm, max);
            cut |= truncate_str(&mut p.exe, max);
            if let Some(u) = &mut p.unit {
                cut |= truncate_str(u, max);
            }
        }
        let t = &mut self.trigger;
        for s in [&mut t.syscall, &mut t.ts, &mut t.detail] {
            cut |= truncate_str(s, max);
        }
        for f in &mut self.files {
            cut |= truncate_str(&mut f.path, max);
        }
        for n in &mut self.network {
            cut |= truncate_str(&mut n.dst, max);
        }
        for a in &mut self.actions {
            for s in [&mut a.action, &mut a.target, &mut a.ts] {
                cut |= truncate_str(s, max);
            }
        }
        cut
    }

    pub fn serialized_len(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |v| v.len())
    }
}

fn truncate_vec<T>(v: &mut Vec<T>, max: usize) -> bool {
    let cut = v.len() > max;
    v.truncate(max);
    cut
}

fn truncate_str(s: &mut String, max: usize) -> bool {
    if s.len() <= max {
        return false;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(pid: u32, argv: Vec<String>) -> ProcNode {
        ProcNode {
            pid,
            ppid: pid.saturating_sub(1),
            comm: "sh".into(),
            exe: "/bin/sh".into(),
            argv,
            uid: 33,
            unit: None,
        }
    }

    fn files(n: usize, path_len: usize) -> Vec<FileAccess> {
        (0..n)
            .map(|i| FileAccess {
                path: format!("/{i}/{}", "p".repeat(path_len)),
                op: FileOp::Read,
            })
            .collect()
    }

    #[test]
    fn small_trace_is_untouched() {
        let t = Trace {
            process_tree: vec![node(1, vec!["sh".into()])],
            files: files(3, 10),
            ..Trace::default()
        };
        assert_eq!(t.clone().bounded(), t);
    }

    #[test]
    fn list_and_string_bounds() {
        let t = Trace {
            process_tree: (1..=12)
                .map(|pid| node(pid, vec!["a".repeat(300); 10]))
                .collect(),
            trigger: Trigger {
                syscall: "connect".into(),
                ts: "2026-12-03T12:00:00Z".into(),
                pid: 12,
                detail: "é".repeat(400),
            },
            files: files(40, 10),
            network: (0..40)
                .map(|i| NetConn {
                    proto: Proto::Tcp,
                    dst: format!("10.0.0.{i}:80"),
                    pid: 12,
                })
                .collect(),
            actions: (0..10)
                .map(|i| Action {
                    action: "freeze".into(),
                    target: format!("pid {i}"),
                    ok: true,
                    ts: "2026-12-03T12:00:00Z".into(),
                })
                .collect(),
            truncated: false,
        }
        .bounded();

        assert!(t.truncated);
        assert_eq!(t.process_tree.last().unwrap().pid, 12, "keeps the target");
        assert!(t.process_tree.len() <= limits::PROCESS_TREE);
        for p in &t.process_tree {
            assert!(p.argv.len() <= limits::ARGV);
            assert!(p.argv.iter().all(|a| a.len() <= limits::ARG_BYTES));
        }
        assert!(t.trigger.detail.len() <= limits::STRING_BYTES);
        assert!(t.trigger.detail.chars().all(|c| c == 'é'));
        assert!(t.files.len() <= limits::FILES);
        assert!(t.network.len() <= limits::NETWORK);
        assert!(t.actions.len() <= limits::ACTIONS);
        assert!(t.serialized_len() <= limits::TRACE_BYTES);
    }

    #[test]
    fn oversized_trace_drops_file_and_network_tails_first() {
        let t = Trace {
            process_tree: vec![node(7, vec!["python3".into()])],
            files: files(32, 500),
            network: (0..32)
                .map(|i| NetConn {
                    proto: Proto::Udp,
                    dst: format!("192.0.2.{i}:53"),
                    pid: 7,
                })
                .collect(),
            ..Trace::default()
        };
        assert!(t.serialized_len() > limits::TRACE_BYTES);
        let b = t.clone().bounded();
        assert!(b.truncated);
        assert!(b.serialized_len() <= limits::TRACE_BYTES);
        assert_eq!(b.process_tree, t.process_tree);
        assert!(b.files.len() < 32);
        assert_eq!(b.files[..], t.files[..b.files.len()], "keeps the head");
    }

    #[test]
    fn worst_case_fits() {
        let worst = "\u{1}".repeat(limits::STRING_BYTES);
        let p = ProcNode {
            pid: 1,
            ppid: 0,
            comm: worst.clone(),
            exe: worst.clone(),
            argv: vec![worst.clone(); limits::ARGV],
            uid: 0,
            unit: Some(worst.clone()),
        };
        let t = Trace {
            process_tree: vec![p; limits::PROCESS_TREE],
            trigger: Trigger {
                syscall: worst.clone(),
                ts: worst.clone(),
                pid: 1,
                detail: worst.clone(),
            },
            ..Trace::default()
        }
        .bounded();
        assert!(t.truncated);
        assert!(t.serialized_len() <= limits::TRACE_BYTES);
    }
}
