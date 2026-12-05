//! The containment seam. Mirrors the `contain` crate's API so the real executor
//! drops in behind a thin adapter.

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Target {
    pub pid: Option<i32>,
    pub comm: Option<String>,
    pub unit: Option<String>,
    /// Start time from `/proc/<pid>/stat` when flagged; a reused pid has another.
    pub start: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Thaw,
    Kill,
    StopUnit,
}

/// Both calls block. `freeze` is for the local detection path only; network commands
/// reach `act` and nothing else.
pub trait Containment {
    fn freeze(&mut self, incident_id: &str, target: &Target) -> Result<String, String>;
    fn act(
        &mut self,
        incident_id: &str,
        verdict: Verdict,
        target: Option<&Target>,
    ) -> Result<String, String>;
}

impl Target {
    fn describe(&self) -> String {
        match (self.pid, &self.comm, &self.unit) {
            (Some(pid), Some(comm), _) => format!("pid {pid} ({comm})"),
            (Some(pid), None, _) => format!("pid {pid}"),
            (None, _, Some(unit)) => unit.clone(),
            _ => "nothing".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Freeze {
        incident_id: String,
        target: Target,
    },
    Act {
        incident_id: String,
        verdict: Verdict,
        target: Option<Target>,
    },
}

/// Test fake: records every call, freezes always succeed, `act` succeeds only for an
/// incident it froze.
#[derive(Debug, Default)]
pub struct RecordingContain {
    pub calls: Vec<Call>,
    held: HashMap<String, Target>,
}

impl Containment for RecordingContain {
    fn freeze(&mut self, incident_id: &str, target: &Target) -> Result<String, String> {
        self.calls.push(Call::Freeze {
            incident_id: incident_id.to_owned(),
            target: target.clone(),
        });
        self.held.insert(incident_id.to_owned(), target.clone());
        Ok(format!("froze {}", target.describe()))
    }

    fn act(
        &mut self,
        incident_id: &str,
        verdict: Verdict,
        target: Option<&Target>,
    ) -> Result<String, String> {
        self.calls.push(Call::Act {
            incident_id: incident_id.to_owned(),
            verdict,
            target: target.cloned(),
        });
        let held = self
            .held
            .remove(incident_id)
            .ok_or("nothing frozen for this incident")?;
        Ok(format!("{verdict:?} {}", held.describe()))
    }
}
