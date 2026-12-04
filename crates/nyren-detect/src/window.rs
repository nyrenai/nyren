//! Recent events per process tree.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::event::{Event, ProcInfo};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Window {
    /// `unit:<name>` or `pid:<pid>` of the oldest non-init ancestor.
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
    if let Some(u) = &p.unit {
        return format!("unit:{u}");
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
