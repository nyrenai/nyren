//! The containment seam. Mirrors the `contain` crate's API so the real executor
//! drops in behind a thin adapter.

use std::collections::HashMap;
use std::path::PathBuf;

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

    /// Every field set in `self` equals the one in `held`.
    fn matches(&self, held: &Target) -> bool {
        (self.pid.is_none() || self.pid == held.pid)
            && (self.comm.is_none() || self.comm == held.comm)
            && (self.unit.is_none() || self.unit == held.unit)
            && (self.start.is_none() || self.start == held.start)
    }
}

/// Local executor: SIGSTOP / SIGCONT / SIGKILL by pid and `systemctl stop` on Linux,
/// `Err` elsewhere. `act` only touches what the same incident froze.
pub struct LocalContain {
    held: HashMap<String, Target>,
    systemctl: PathBuf,
}

impl Default for LocalContain {
    fn default() -> Self {
        LocalContain {
            held: HashMap::new(),
            systemctl: PathBuf::from("/usr/bin/systemctl"),
        }
    }
}

impl Containment for LocalContain {
    fn freeze(&mut self, incident_id: &str, target: &Target) -> Result<String, String> {
        let pid = target.pid.ok_or("freeze needs a pid")?;
        check_pid(pid)?;
        signal(pid, Sig::Stop)?;
        self.held.insert(incident_id.to_owned(), target.clone());
        Ok(format!("froze {}", target.describe()))
    }

    fn act(
        &mut self,
        incident_id: &str,
        verdict: Verdict,
        target: Option<&Target>,
    ) -> Result<String, String> {
        let held = self
            .held
            .get(incident_id)
            .ok_or("nothing frozen for this incident")?;
        if target.is_some_and(|t| !t.matches(held)) {
            return Err("target does not match the frozen one".into());
        }
        let what = held.describe();
        let detail = match verdict {
            Verdict::Thaw => {
                signal(held.pid.ok_or("no pid held")?, Sig::Cont)?;
                format!("thawed {what}")
            }
            Verdict::Kill => {
                signal(held.pid.ok_or("no pid held")?, Sig::Kill)?;
                format!("killed {what}")
            }
            Verdict::StopUnit => {
                let unit = held.unit.as_deref().ok_or("no unit known")?;
                stop_unit(&self.systemctl, unit)?;
                format!("stopped {unit}")
            }
        };
        self.held.remove(incident_id);
        Ok(detail)
    }
}

fn check_pid(pid: i32) -> Result<(), String> {
    if pid <= 1 {
        return Err(format!("refusing pid {pid}"));
    }
    if pid as u32 == std::process::id() || pid as u32 == std::os::unix::process::parent_id() {
        return Err("refusing own or parent pid".into());
    }
    Ok(())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum Sig {
    Stop,
    Cont,
    Kill,
}

#[cfg(target_os = "linux")]
fn signal(pid: i32, sig: Sig) -> Result<(), String> {
    let sig = match sig {
        Sig::Stop => libc::SIGSTOP,
        Sig::Cont => libc::SIGCONT,
        Sig::Kill => libc::SIGKILL,
    };
    // SAFETY: kill(2) takes plain integers.
    if unsafe { libc::kill(pid, sig) } == 0 {
        Ok(())
    } else {
        Err(format!("kill({pid}): {}", std::io::Error::last_os_error()))
    }
}

#[cfg(not(target_os = "linux"))]
fn signal(_pid: i32, _sig: Sig) -> Result<(), String> {
    Err("unsupported platform".into())
}

#[cfg(target_os = "linux")]
fn stop_unit(systemctl: &std::path::Path, unit: &str) -> Result<(), String> {
    let out = std::process::Command::new(systemctl)
        .args(["stop", "--", unit])
        .output()
        .map_err(|e| format!("systemctl: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "systemctl stop failed ({}): {}",
            out.status,
            err.trim().chars().take(200).collect::<String>()
        ))
    }
}

#[cfg(not(target_os = "linux"))]
fn stop_unit(_systemctl: &std::path::Path, _unit: &str) -> Result<(), String> {
    Err("unsupported platform".into())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_refuses_low_self_and_unfrozen() {
        let mut c = LocalContain::default();
        for pid in [0, 1, std::process::id() as i32] {
            let t = Target {
                pid: Some(pid),
                ..Target::default()
            };
            assert!(c.freeze("inc", &t).is_err(), "pid {pid}");
        }
        assert!(c.act("inc", Verdict::Kill, None).is_err());
    }
}
