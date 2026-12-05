//! Recent events per process tree.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::event::{Event, ProcInfo};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Window {
    /// The process tree's grouping key: `unit:<system unit>`, `nonsys:<display label>` for a
    /// non-system unit, or `pid:<pid>` of the oldest non-init ancestor.
    pub root: String,
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, Copy)]
pub struct WindowConfig {
    pub span_ns: u64,
    pub max_events: usize,
    /// Roots idle for this long are dropped.
    pub idle_ns: u64,
}

impl Default for WindowConfig {
    fn default() -> Self {
        WindowConfig {
            span_ns: 5_000_000_000,
            max_events: 128,
            idle_ns: 60_000_000_000,
        }
    }
}

pub fn root_of(p: &ProcInfo) -> String {
    // A genuine system unit groups the whole unit (its cgroup is frozen as one). Anything else
    // groups by its display label in a SEPARATE namespace, so a user-session or container unit
    // named like a host service never shares that service's incident tree (its events are not
    // absorbed as "related", nor its evidence merged) while the prior per-label grouping stands.
    if let Some(u) = &p.system_unit {
        return format!("unit:{u}");
    }
    if let Some(label) = &p.unit {
        return format!("nonsys:{label}");
    }
    let pid = p
        .ancestry
        .iter()
        .rev()
        .find(|(pid, _)| *pid > 2)
        .map(|(pid, _)| *pid)
        .unwrap_or(p.pid);
    format!("pid:{pid}")
}

#[derive(Debug, Default)]
pub struct Windows {
    cfg: WindowConfig,
    trees: HashMap<String, (u64, VecDeque<Event>)>,
    last_sweep: u64,
}

impl Windows {
    pub fn new(cfg: WindowConfig) -> Self {
        Windows {
            cfg,
            trees: HashMap::new(),
            last_sweep: 0,
        }
    }

    /// Adds the event and returns its root; the window then holds it as the last event.
    pub fn push(&mut self, ev: Event) -> String {
        let root = root_of(&ev.proc);
        let ts = ev.ts;
        let span = self.cfg.span_ns;
        let max = self.cfg.max_events;
        let (last, q) = self.trees.entry(root.clone()).or_default();
        *last = ts;
        q.push_back(ev);
        while q.len() > max || q.front().is_some_and(|f| f.ts + span < ts) {
            q.pop_front();
        }
        if ts.saturating_sub(self.last_sweep) > self.cfg.idle_ns {
            let idle = self.cfg.idle_ns;
            self.trees.retain(|_, (l, _)| l.saturating_add(idle) >= ts);
            self.last_sweep = ts;
        }
        root
    }

    pub fn events(&self, root: &str) -> impl Iterator<Item = &Event> {
        self.trees.get(root).into_iter().flat_map(|(_, q)| q.iter())
    }

    pub fn snapshot(&self, root: &str) -> Window {
        Window {
            root: root.to_string(),
            events: self.events(root).cloned().collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.trees.len()
    }

    pub fn is_empty(&self) -> bool {
        self.trees.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(unit: Option<&str>, system_unit: Option<&str>) -> ProcInfo {
        ProcInfo {
            pid: 500,
            ppid: 400,
            comm: "sh".into(),
            exe: "/bin/sh".into(),
            uid: 1000,
            cmdline: "sh".into(),
            ancestry: vec![(400, "bash".into()), (1, "systemd".into())],
            unit: unit.map(str::to_owned),
            system_unit: system_unit.map(str::to_owned),
            start: None,
        }
    }

    /// A host-managed unit groups by its top-slice-qualified recorded unit; a user/container unit
    /// named the same has no recorded unit and groups in a separate namespace, so the two never
    /// share a window root — for a `system.slice` host service AND for one in any other
    /// root-managed slice (`nyren.slice`, `init.scope`, a custom slice), which was the gap.
    #[test]
    fn non_system_unit_does_not_collide_with_a_host_unit() {
        // Host services, keyed by the full qualified recorded unit.
        assert_eq!(
            root_of(&proc(
                Some("sshd.service"),
                Some("system.slice/sshd.service")
            )),
            "unit:system.slice/sshd.service"
        );
        assert_eq!(
            root_of(&proc(
                Some("nyrend.service"),
                Some("nyren.slice/nyrend.service")
            )),
            "unit:nyren.slice/nyrend.service"
        );
        assert_eq!(
            root_of(&proc(Some("init.scope"), Some("init.scope"))),
            "unit:init.scope"
        );
        // A user/container unit named like any of them has no recorded unit → `nonsys:`.
        assert_eq!(
            root_of(&proc(Some("sshd.service"), None)),
            "nonsys:sshd.service"
        );
        // The nyren.slice collision that plain `system_unit` (system.slice only) left open:
        // the user key never equals the host key.
        assert_ne!(
            root_of(&proc(Some("nyrend.service"), None)),
            root_of(&proc(
                Some("nyrend.service"),
                Some("nyren.slice/nyrend.service")
            )),
        );
        // Distinct user apps still group apart; one with no unit at all groups by its tree.
        assert_eq!(
            root_of(&proc(Some("app-a.scope"), None)),
            "nonsys:app-a.scope"
        );
        assert_eq!(root_of(&proc(None, None)), "pid:400");
    }
}
