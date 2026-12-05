//! Recorded windows extracted from a trace and labelled from a workload manifest.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::event::Event;
use crate::judge;
use crate::prefilter::{Decision, Kind, Prefilter, PrefilterConfig};
use crate::window::Window;

/// One workload step from the recording driver.
#[derive(Debug, Clone, Deserialize)]
pub struct Step {
    pub step: String,
    #[serde(default)]
    pub malicious: bool,
    #[serde(default)]
    pub kind: Option<Kind>,
    /// Exact unit names, or `session-` for any login session.
    #[serde(default)]
    pub units: Vec<String>,
    pub t0: u64,
    #[serde(default)]
    pub t1: u64,
}

fn default_decision() -> Decision {
    Decision::Ambiguous
}

/// A prefilter candidate window with its label.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Labelled {
    pub id: String,
    pub malicious: bool,
    /// Expected kind, malicious windows only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<Kind>,
    /// The driver step the window falls in, `background` if none.
    pub step: String,
    pub rule: String,
    #[serde(default = "default_decision")]
    pub decision: Decision,
    pub prefilter_kind: Kind,
    pub score: f64,
    pub flag: String,
    pub window: Window,
}

/// Boat's own agent and the recording harness, dropped before the prefilter.
pub fn harness_noise(e: &Event) -> bool {
    let unit = e.proc.unit.as_deref().unwrap_or("");
    unit.starts_with("ascii-")
        || unit == "ops-driver.service"
        || unit == "nyren-rec.service"
        || e.proc.ancestry.iter().any(|(_, c)| c.starts_with("ascii-"))
}

/// Seconds after a step ends that its events still count as its own.
const TAIL_NS: u64 = 3_000_000_000;

fn step_of<'a>(steps: &'a [Step], unit: Option<&str>, ts: u64) -> Option<&'a Step> {
    let unit = unit?;
    steps.iter().find(|s| {
        ts >= s.t0
            && ts <= s.t1 + TAIL_NS
            && s.units.iter().any(|u| {
                if u.ends_with('-') {
                    unit.starts_with(u.as_str())
                } else {
                    unit == u
                }
            })
    })
}

/// Runs a recording through the default prefilter (novelty learning from the first event) and
/// keeps candidates labelled by the step whose unit and time they fall in. When `all` is false,
/// keeps only [`Decision::Ambiguous`] candidates; when `all` is true, also keeps
/// [`Decision::Signature`] candidates. Repeats of one signal from one root within a step are
/// kept once; windows keep the newest [`judge::MAX_LINES`] events, the ones the judge renders.
pub fn extract(events: &[Event], steps: &[Step], prefix: &str, all: bool) -> Vec<Labelled> {
    let mut pf = Prefilter::new(PrefilterConfig::default());
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for e in events.iter().filter(|e| !harness_noise(e)) {
        let Some(c) = pf.push(e.clone()) else {
            continue;
        };
        if !all && c.decision != Decision::Ambiguous {
            continue;
        }
        let step = step_of(steps, c.target.unit.as_deref(), e.ts);
        if !seen.insert((
            c.window.root.clone(),
            step.map(|s| s.t0),
            c.decision,
            c.rule.clone(),
            c.signal.clone(),
        )) {
            continue;
        }
        let malicious = step.is_some_and(|s| s.malicious);
        let flag = judge::flag(&c);
        let mut window = c.window;
        let skip = window.events.len().saturating_sub(judge::MAX_LINES);
        window.events.drain(..skip);
        out.push(Labelled {
            id: format!("{prefix}-{:04}", out.len()),
            malicious,
            kind: step.filter(|s| s.malicious).and_then(|s| s.kind),
            step: step.map_or("background".into(), |s| s.step.clone()),
            rule: c.rule.clone(),
            decision: c.decision,
            prefilter_kind: c.kind,
            score: c.score,
            flag,
            window,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{EventKind, ProcInfo};

    #[test]
    fn labelled_decision_defaults_to_ambiguous() {
        let legacy = r#"{"id":"x-0000","malicious":false,"step":"s","rule":"ssh_key_read","prefilter_kind":"credential_access","score":0.55,"flag":"cp read /root/.ssh/id_ed25519 (ssh private key read by a non-ssh tool)","window":{"root":"unit:session-1.scope","events":[]}}"#;
        let l: Labelled = serde_json::from_str(legacy).unwrap();
        assert_eq!(l.decision, Decision::Ambiguous);

        let sig = r#"{"id":"x-0001","malicious":false,"step":"s","rule":"preload_write","decision":"signature","prefilter_kind":"persistence","score":0.95,"flag":"bash write /etc/ld.so.preload (ld.so.preload injects a library into every process)","window":{"root":"unit:session-1.scope","events":[]}}"#;
        let l: Labelled = serde_json::from_str(sig).unwrap();
        assert_eq!(l.decision, Decision::Signature);
    }

    #[test]
    fn extract_all_includes_signatures() {
        let proc = ProcInfo {
            pid: 50,
            ppid: 1,
            comm: "bash".into(),
            exe: "/usr/bin/bash".into(),
            uid: 0,
            cmdline: "bash".into(),
            ancestry: vec![(1, "systemd".into())],
            unit: Some("session-1.scope".into()),
            system_unit: None,
            start: None,
        };
        let events = vec![
            Event {
                ts: 1_000,
                proc: proc.clone(),
                kind: EventKind::Open {
                    path: "/etc/ld.so.preload".into(),
                    write: true,
                },
            },
            Event {
                ts: 2_000,
                proc,
                kind: EventKind::Open {
                    path: "/root/.ssh/id_ed25519".into(),
                    write: false,
                },
            },
        ];
        let ambig_only = extract(&events, &[], "t", false);
        assert_eq!(ambig_only.len(), 1);
        assert_eq!(ambig_only[0].decision, Decision::Ambiguous);
        assert_eq!(ambig_only[0].rule, "ssh_key_read");

        let both = extract(&events, &[], "t", true);
        assert_eq!(both.len(), 2);
        assert_eq!(both[0].decision, Decision::Signature);
        assert_eq!(both[0].rule, "preload_write");
        assert_eq!(both[1].decision, Decision::Ambiguous);
        assert_eq!(both[1].rule, "ssh_key_read");
    }
}
